package masterdns

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"masterdnsvpn-go/lib/testserver"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// Behind a filter that answers every name of the domain which is not base32 with nothing, as on an
// Iranian line, name_encoding base32 carries a session. The default does not.
func TestH_MasterDNSBase32Names(t *testing.T) {
	t.Parallel()
	domain := validOptions().Domains[0]
	server, key, err := testserver.Start(t.Context(), domain, t.TempDir())
	require.NoError(t, err)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	filter := &dns.Server{PacketConn: pc, UDPSize: 4096, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		if name, tunnel := strings.CutSuffix(strings.ToLower(r.Question[0].Name), "."+dns.Fqdn(domain)); !tunnel || strings.ContainsAny(name, "0189") {
			m := new(dns.Msg)
			_ = w.WriteMsg(m.SetReply(r))
			return
		}
		client := &dns.Client{Net: "udp", UDPSize: 4096, Timeout: 2 * time.Second}
		if answer, _, err := client.Exchange(r, server); err == nil {
			_ = w.WriteMsg(answer)
		}
	})}
	go filter.ActivateAndServe()
	t.Cleanup(func() { filter.Shutdown() })

	options := validOptions()
	options.Key, options.LogLevel, options.Resolvers = key, "error", []string{pc.LocalAddr().String()}
	out := newTestOutbound(t, options)
	require.NotNil(t, out.pool, "the pool is on by default")
	require.Error(t, out.probeTunnel(context.Background(), options.Resolvers[0]))

	options.NameEncoding = "base32"
	out = newTestOutbound(t, options)
	require.NoError(t, out.PreStart())
	require.NoError(t, out.PostStart())
	require.NoError(t, out.waitReady(t.Context()))

	options.NameEncoding = "base64"
	_, err = NewOutbound(context.Background(), nil, nil, "", options)
	require.ErrorContains(t, err, "name_encoding")
}
