package soar

import (
	"context"
	"encoding/base64"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/sagernet/sing-box/option"
	"github.com/stretchr/testify/require"
)

// startHijacker runs a resolver that answers ordinary names and gives the tunnel's names an empty
// answer of its own, as Shecan in Iran does.
func startHijacker(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	server := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		if r.Question[0].Qtype == dns.TypeA {
			rr, _ := dns.NewRR(r.Question[0].Name + " 60 IN A 192.0.2.1")
			m.Answer = append(m.Answer, rr)
		}
		_ = w.WriteMsg(m)
	})}
	go server.ActivateAndServe()
	t.Cleanup(func() { server.Shutdown() })
	return pc.LocalAddr().String()
}

// A resolver that answers ordinary names and hijacks the tunnel's stays out of the pool. The
// tunnel server itself, reached directly, joins: it answers its own zone and nothing else.
func TestH_SoarPoolAdmitsOnlyTunnelResolvers(t *testing.T) {
	t.Parallel()
	pub, priv := testKey(t)
	server := startSoarServer(t, priv, startEcho(t))
	hijacker := startHijacker(t)
	out := newTestOutbound(t, option.SoarOptions{
		Domain:    testZone,
		PublicKey: base64.StdEncoding.EncodeToString(pub),
		Resolvers: []string{hijacker, server},
	})
	require.NoError(t, out.PreStart())
	require.NoError(t, out.PostStart())
	echoThrough(t, out)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	require.Error(t, out.probeTunnel(ctx, hijacker))
	require.NoError(t, out.probeTunnel(ctx, server))
	require.Equal(t, 1, out.PoolResolvers())
}

// A resolver that refuses TXT but forwards AAAA joins when there is no other.
func TestH_SoarPoolTakesAnAAAAResolver(t *testing.T) {
	t.Parallel()
	pub, priv := testKey(t)
	server := startSoarServer(t, priv, startEcho(t))
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	relay := &dns.Server{PacketConn: pc, UDPSize: 4096, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		if r.Question[0].Qtype == dns.TypeTXT {
			m := new(dns.Msg)
			m.SetRcode(r, dns.RcodeRefused)
			_ = w.WriteMsg(m)
			return
		}
		client := &dns.Client{Net: "udp", UDPSize: 4096, Timeout: 3 * time.Second}
		if resp, _, err := client.Exchange(r, server); err == nil {
			_ = w.WriteMsg(resp)
		}
	})}
	go relay.ActivateAndServe()
	t.Cleanup(func() { relay.Shutdown() })
	out := newTestOutbound(t, option.SoarOptions{
		Domain:    testZone,
		PublicKey: base64.StdEncoding.EncodeToString(pub),
		Resolvers: []string{pc.LocalAddr().String()},
	})
	require.NoError(t, out.PreStart())
	require.NoError(t, out.PostStart())
	echoThrough(t, out)
}
