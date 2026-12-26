package dnspool

import (
	"context"
	"net"
	"net/url"
	"strconv"
	"time"

	multidns "github.com/hiddify/hmrd_multi_resolver_dns"
	mDNS "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/dns/transport"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
)

// ProbeTimeout is how long one probe may take.
const ProbeTimeout = 5 * time.Second

// QueryType reads a record type name (a, aaaa, cname, mx, ns, ptr, soa, srv, txt); anything else
// is A.
func QueryType(record string) uint16 {
	switch record {
	case "a":
		return mDNS.TypeA
	case "aaaa":
		return mDNS.TypeAAAA
	case "cname":
		return mDNS.TypeCNAME
	case "mx":
		return mDNS.TypeMX
	case "ns":
		return mDNS.TypeNS
	case "ptr":
		return mDNS.TypePTR
	case "soa":
		return mDNS.TypeSOA
	case "srv":
		return mDNS.TypeSRV
	case "txt":
		return mDNS.TypeTXT
	default:
		return mDNS.TypeA
	}
}

// BuildQuery builds a recursive query for name and qtype.
func BuildQuery(name string, qtype uint16) *mDNS.Msg {
	m := new(mDNS.Msg)
	m.SetQuestion(mDNS.Fqdn(name), qtype)
	m.RecursionDesired = true
	return m
}

// Probe sends one ordinary query for name to a resolver and returns the answer. It is the check
// a tunnel runs before it uses a resolver: a resolver that does not answer a normal query will
// not carry a tunnel either. The resolver is written as the pool reads it ("1.1.1.1:53",
// "tcp://...", "dot://host:853", "https://host/dns-query"); the query uses sing-box's DNS
// transports with the given dialer options, so bind_interface and the platform's socket
// protection apply.
func Probe(ctx context.Context, logger log.ContextLogger, resolver string, name string, qtype uint16, dialerOptions option.DialerOptions) (*mDNS.Msg, error) {
	return Exchange(ctx, logger, resolver, BuildQuery(name, qtype), dialerOptions)
}

// Exchange sends one query to a resolver, written as Probe reads it, and returns the answer, within
// ProbeTimeout. A tunnel uses it to send its own test query, one only its server answers.
func Exchange(ctx context.Context, logger log.ContextLogger, resolver string, query *mDNS.Msg, dialerOptions option.DialerOptions) (*mDNS.Msg, error) {
	config, err := multidns.ParseResolverURL(resolver)
	if err != nil {
		return nil, err
	}
	local := option.RawLocalDNSServerOptions{DialerOptions: dialerOptions}
	var trans adapter.DNSTransport
	switch config.Protocol {
	case multidns.ProtoDoH:
		u, err := url.Parse(config.Address)
		if err != nil {
			return nil, err
		}
		port := uint16(443)
		if p := u.Port(); p != "" {
			n, err := strconv.ParseUint(p, 10, 16)
			if err != nil {
				return nil, E.Cause(err, "resolver port")
			}
			port = uint16(n)
		}
		trans, err = transport.NewHTTPS(ctx, logger, "probe", option.RemoteHTTPSDNSServerOptions{
			RemoteTLSDNSServerOptions: option.RemoteTLSDNSServerOptions{
				RemoteDNSServerOptions: option.RemoteDNSServerOptions{
					RawLocalDNSServerOptions: local,
					DNSServerAddressOptions:  option.DNSServerAddressOptions{Server: u.Hostname(), ServerPort: port},
				},
			},
			Path: u.Path,
		})
		if err != nil {
			return nil, err
		}
	default:
		host, portStr, err := net.SplitHostPort(config.Address)
		if err != nil {
			return nil, err
		}
		n, err := strconv.ParseUint(portStr, 10, 16)
		if err != nil {
			return nil, E.Cause(err, "resolver port")
		}
		remote := option.RemoteDNSServerOptions{
			RawLocalDNSServerOptions: local,
			DNSServerAddressOptions:  option.DNSServerAddressOptions{Server: host, ServerPort: uint16(n)},
		}
		switch config.Protocol {
		case multidns.ProtoTCP:
			trans, err = transport.NewTCP(ctx, logger, "probe", remote)
		case multidns.ProtoDoT:
			trans, err = transport.NewTLS(ctx, logger, "probe", option.RemoteTLSDNSServerOptions{RemoteDNSServerOptions: remote})
		default:
			trans, err = transport.NewUDP(ctx, logger, "probe", remote)
		}
		if err != nil {
			return nil, err
		}
	}

	scope := adapter.NewScope(ctx, logger) // the transport lives only for this query
	defer scope.Close()
	if err := scope.Start("dns/probe", trans, adapter.StartStateStart); err != nil {
		return nil, err
	}
	queryCtx, cancel := context.WithTimeout(ctx, ProbeTimeout)
	defer cancel()
	return trans.Exchange(queryCtx, query)
}

// probeInterval is how long a tunnel probe waits for its answer before it is sent again.
const probeInterval = time.Second

// queryGap is the time between the queries of one probe.
const queryGap = 50 * time.Millisecond

// TunnelProbe sends queries, ones that only the tunnel's server can answer, through a resolver until
// check accepts an answer, within ProbeTimeout. It goes the way the pool's queries do, so it waits
// past the empty answers a filter injects, and a lost packet does not fail the resolver. Several
// queries go out queryGap apart, for a server that holds one until the next comes.
func TunnelProbe(ctx context.Context, logger log.ContextLogger, resolver string, queries [][]byte, check func(answer []byte) error, dialerOptions option.DialerOptions) error {
	config, err := multidns.ParseResolverURL(resolver)
	if err != nil {
		return err
	}
	if config.Dialer, err = DialFunc(ctx, dialerOptions, 0); err != nil {
		return err
	}
	options := managerOptions(logger, "probe", PoolOptions{PerAttempt: ProbeTimeout, Deadline: ProbeTimeout, FixedAttemptTimeout: true})
	options.Logger = nil // it says of each resolver that it was added
	manager := multidns.New(options)
	defer manager.Close()
	if _, err = manager.AddResolver(config); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, ProbeTimeout)
	defer cancel()
	answers := make(chan []byte, 8)
	resend := time.NewTicker(probeInterval)
	defer resend.Stop()
	rejected := 0 // answers: a resolver that is only busy says SERVFAIL once
	err = E.New("no answer from the tunnel's server through resolver ", resolver)
	for {
		for i, query := range queries {
			if i > 0 {
				select {
				case <-time.After(queryGap):
				case <-ctx.Done():
					return err
				}
			}
			if submitErr := manager.Submit(query, func(answer []byte) {
				select {
				case answers <- answer:
				default:
				}
			}); submitErr != nil {
				return submitErr
			}
		}
	wait:
		for {
			select {
			case answer := <-answers:
				if checkErr := check(answer); checkErr == nil {
					return nil
				} else if err = checkErr; rejected == 3*len(queries)-1 {
					return err
				}
				rejected++
			case <-resend.C:
				break wait
			case <-ctx.Done():
				return err
			}
		}
	}
}

// DefaultPreTestDomain is the name PreTest asks for.
const DefaultPreTestDomain = "www.google.com"

// PreTest sends one ordinary query, for name and record or the defaults, to a resolver of the
// built-in list: it is cheap, and leaves the many dead ones out before the tunnel's own test. That
// test alone judges a resolver the config names, which may well answer nothing but the tunnel's
// zone (the tunnel server itself, reached directly, refuses every other name), unless the config
// also names what to ask it.
func PreTest(ctx context.Context, logger log.ContextLogger, candidate Candidate, name string, record string, dialerOptions option.DialerOptions) error {
	if name == "" {
		if !candidate.Auto {
			return nil
		}
		name = DefaultPreTestDomain
	}
	response, err := Probe(ctx, logger, candidate.Address, name, QueryType(record), dialerOptions)
	return CheckAnswer(candidate.Address, response, err)
}

// CheckAnswer is the probe's verdict: an error when the answer is missing or empty.
func CheckAnswer(resolver string, response *mDNS.Msg, err error) error {
	if err != nil {
		return err
	}
	if response == nil || len(response.Answer) == 0 {
		return E.New("no record in the answer of resolver ", resolver)
	}
	return nil
}
