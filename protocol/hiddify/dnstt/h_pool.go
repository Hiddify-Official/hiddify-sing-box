package dnstt

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"net"
	"strings"

	mDNS "github.com/miekg/dns"
	dnstt "github.com/net2share/vaydns/client"
	"github.com/sagernet/sing-box/common/dnspool"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
)

// The outbound's resolver pool (common/dnspool), which the tunnel sees as its one resolver.
//
// VayDNS itself takes the first answer without an error code for the resolver's, so the empty
// answers a filter injects before the real ones cost it the real ones; it opens its DoH and DoT
// connections past the platform's socket protection, which on a VPN loops them into the tunnel; and
// it spreads its queries over several resolvers in turns, whatever each of them drops. The pool does
// none of that, so it carries the queries unless the config turns it off.

const (
	poolMaxResolvers = 10
	// poolProbeConcurrency is how many resolvers are tested at once.
	poolProbeConcurrency = 100
	// poolWorkers is how many queries the tunnel keeps at the pool: each worker has one out.
	poolWorkers = 300
	// testWorkers is that for the test of one resolver, a handshake.
	testWorkers = 16
	// maxTestTunnels is how many of these tests run at once.
	maxTestTunnels = 8
)

// usePool reports whether the tunnel's queries go through the pool: unless smart_pool is false or
// every resolver is to have a tunnel of its own, and always for a resolver that is not plain UDP.
func usePool(options option.DnsttOptions, resolvers []dnspool.Candidate) bool {
	for _, candidate := range resolvers {
		if candidate.Auto {
			continue
		}
		if resolver, _ := getResolver(options, candidate.Address); resolver.ResolverType != dnstt.ResolverTypeUDP {
			return true
		}
	}
	return options.SmartPool.IsEnabledOr(!options.SingleResolver)
}

func poolOptions(options option.DnsttOptions) dnspool.PoolOptions {
	poolOptions := dnspool.PoolOptionsFrom(options.SmartPool)
	if options.UTLSClientHelloID != "" {
		poolOptions.UTLS = dnstt.UTLSLookup(options.UTLSClientHelloID)
	}
	return poolOptions
}

// poolResolver is the pool as VayDNS's resolver: on the loopback, so without a socket control, and
// with one socket for each worker.
func poolResolver(options option.DnsttOptions, address string) dnstt.Resolver {
	resolver := dnstt.Resolver{ResolverType: dnstt.ResolverTypeUDP, ResolverAddr: address, UDPReuseSockets: true, UDPWorkers: poolWorkers}
	if common.LowMemory {
		resolver.UDPWorkers = dnstt.DefaultUDPWorkers
	}
	if options.UdpWorkers != nil {
		resolver.UDPWorkers = *options.UdpWorkers
	}
	if options.UdpTimeout != nil {
		resolver.UDPTimeout = options.UdpTimeout.Build()
	}
	return resolver
}

// fillPool puts the resolvers that carry a tunnel to the server into the pool, the ones that worked
// before first, and tests more whenever fewer work.
func (h *Outbound) fillPool() {
	candidates := h.candidateResolvers
	history := h.loadHistory()
	history.Sort(candidates)
	discovery := h.options.SmartPool.DiscoveryOptions()
	want, concurrency := poolMaxResolvers, poolProbeConcurrency
	if discovery.Want > 0 {
		want = discovery.Want
	}
	if discovery.Concurrency > 0 {
		concurrency = discovery.Concurrency
	}
	h.pool.Fill(h.ctx, h.logger, dnspool.FillOptions{
		Candidates:  candidates,
		Probe:       h.testResolver,
		Want:        want,
		Concurrency: concurrency,
		Pace:        discovery.Pace.Build(),
		History:     history,
		Cache:       h.cache,
		HistoryKey:  h.historyKey(),
		OnFirst:     h.setReady,
		OnNone:      func() { h.ready.set(stateFailed) },
	})
}

// testPoll asks the server for a packet through one resolver, as an idle tunnel does, under a name as
// long as the tunnel's longest. It costs two queries, and most resolvers that do not carry the tunnel
// fail here.
func (h *Outbound) testPoll(ctx context.Context, address string) error {
	// The server holds an idle poll for a second, or until the next one comes. Google answers
	// SERVFAIL for a held one once it knows the server as a fast one, so there are two.
	var record uint16
	var polls [][]byte
	for range 2 {
		query, err := pollQuery(h.options)
		if err != nil {
			return err
		}
		wire, err := query.Pack()
		if err != nil {
			return err
		}
		record = query.Question[0].Qtype
		polls = append(polls, wire)
	}
	return dnspool.TunnelProbe(ctx, h.logger, address, polls, func(wire []byte) error {
		answer := new(mDNS.Msg)
		if err := answer.Unpack(wire); err != nil {
			return err
		}
		for _, rr := range answer.Answer {
			if answer.Rcode == mDNS.RcodeSuccess && rr.Header().Rrtype == record {
				return nil
			}
		}
		return E.New("no answer of the tunnel's server: ", mDNS.RcodeToString[answer.Rcode])
	}, h.options.DialerOptions)
}

// pollQuery is a query of a new client without a packet.
func pollQuery(options option.DnsttOptions) (*mDNS.Msg, error) {
	server, err := newTunnelServer(options)
	if err != nil {
		return nil, err
	}
	idSize, nameLen := 2, 101 // VayDNS's defaults, then DNSTT's
	if options.DnsttCompat {
		idSize, nameLen = 8, 253
	} else if server.ClientIDSize > 0 {
		idSize = server.ClientIDSize
	}
	if server.MaxQnameLen > 0 {
		nameLen = server.MaxQnameLen
	}
	payload := make([]byte, max(dnstt.DNSNameCapacity(server.Addr, nameLen, server.MaxNumLabels), idSize+1))
	_, _ = rand.Read(payload)
	payload[idSize] = 223 // the length of a packet that is not there: the server leaves the rest
	encoded := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(payload))
	var name strings.Builder
	for len(encoded) > 0 {
		label := encoded[:min(len(encoded), 63)]
		encoded = encoded[len(label):]
		name.WriteString(label + ".")
	}
	name.WriteString(strings.Trim(strings.TrimSpace(options.Domain), ".") + ".")
	record, known := mDNS.StringToType[strings.ToUpper(options.RecordType)]
	if !known {
		record = mDNS.TypeTXT
	}
	query := new(mDNS.Msg)
	query.SetQuestion(name.String(), record)
	query.SetEdns0(4096, false)
	return query, nil
}

// testTunnel makes a tunnel to the server through one resolver, over a pool of its own.
func (h *Outbound) testTunnel(address string) error {
	options := poolOptions(h.options)
	dial, err := dnspool.DialFunc(h.ctx, h.options.DialerOptions, options.QueriesPerSocket)
	if err != nil {
		return err
	}
	options.FailFast = true
	pool, err := dnspool.StartPool(h.logger, h.Tag()+" test", options, dial)
	if err != nil {
		return err
	}
	defer pool.Close()
	if err = pool.Add(address); err != nil {
		return err
	}
	resolver := poolResolver(h.options, pool.Addr())
	resolver.UDPWorkers = testWorkers
	type result struct {
		tunnel *dnstt.Tunnel
		err    error
	}
	made := make(chan result, 1)
	go func() {
		tunnel, err := h.createDnsttTunnel([]dnstt.Resolver{resolver})
		made <- result{tunnel, err}
	}()
	var tunnel *dnstt.Tunnel
	select {
	case r := <-made:
		if r.err != nil {
			return r.err
		}
		tunnel = r.tunnel
	case <-h.ctx.Done():
		go func() {
			if r := <-made; r.tunnel != nil {
				r.tunnel.Close()
			}
		}()
		return net.ErrClosed
	}
	defer tunnel.Close()
	conn, err := tunnel.OpenStream()
	if err != nil {
		return E.Cause(err, "open a stream")
	}
	return conn.Close()
}

// resolversInUse is how many resolvers carry the tunnel.
func (h *Outbound) resolversInUse() int {
	if h.pool != nil {
		return len(h.pool.Manager().Resolvers())
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.resolvers)
}
