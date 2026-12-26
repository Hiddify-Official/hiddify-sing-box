//go:build with_quic && with_shadowquic

package box_test

import (
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/hiddify/quicsilence"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"

	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// hStartCutRelay forwards UDP to server. After cut the flows that exist are lost, both ways and without
// an error, as when a filter drops them or a NAT forgets them; new ones work.
func hStartCutRelay(t *testing.T, server int) (port int, cut func()) {
	t.Helper()
	listener, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	var generation atomic.Int64
	type flow struct {
		conn       *net.UDPConn
		generation int64
	}
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop); listener.Close() })
	go func() {
		flows := make(map[string]*flow)
		buffer := make([]byte, 65535)
		for {
			n, source, err := listener.ReadFromUDP(buffer)
			if err != nil {
				return
			}
			current := flows[source.String()]
			if current == nil {
				conn, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: server})
				if err != nil {
					return
				}
				current = &flow{conn, generation.Load()}
				flows[source.String()] = current
				go func() {
					<-stop
					conn.Close()
				}()
				go func() {
					reply := make([]byte, 65535)
					for {
						n, err := conn.Read(reply)
						if err != nil {
							return
						}
						if current.generation == generation.Load() {
							listener.WriteToUDP(reply[:n], source)
						}
					}
				}()
			}
			if current.generation == generation.Load() {
				current.conn.Write(buffer[:n])
			}
		}
	}()
	return listener.LocalAddr().(*net.UDPAddr).Port, func() { generation.Add(1) }
}

// When the flow of a QUIC proxy is cut, new connections work again soon after quicsilence.Timeout.
// They hung for 30 seconds, until QUIC gave the old one up.
func TestH_QUICProxiesLeaveASilentConnection(t *testing.T) {
	certPEM, keyPEM := hSelfSignedPEM(t)
	serverTLS := `"tls": {"enabled": true, "server_name": "example.com", "alpn": ["h3"], "certificate": [` + hJuicityJSON(certPEM) + `], "key": [` + hJuicityJSON(keyPEM) + `]}`
	const clientTLS = `"tls": {"enabled": true, "server_name": "example.com", "alpn": ["h3"], "insecure": true}`
	const user = `"uuid": "` + hInteropUUID + `", "password": "secret"`
	upstream := hStartUDPEcho(t) // ShadowQUIC's decoy, not used
	echo := hStartEcho(t)
	for _, protocol := range []struct{ name, server, client string }{
		{"hysteria2", `"type": "hysteria2", "users": [{"password": "secret"}], ` + serverTLS, `"type": "hysteria2", "password": "secret", ` + clientTLS},
		{"hysteria", `"type": "hysteria", "up_mbps": 100, "down_mbps": 100, "users": [{"auth_str": "secret"}], ` + serverTLS, `"type": "hysteria", "up_mbps": 100, "down_mbps": 100, "auth_str": "secret", ` + clientTLS},
		{"tuic", `"type": "tuic", "users": [{` + user + `}], ` + serverTLS, `"type": "tuic", ` + user + `, ` + clientTLS},
		{"juicity", `"type": "juicity", "users": [{` + user + `}], ` + serverTLS, `"type": "juicity", ` + user + `, ` + clientTLS},
		{"quic", `"type": "vless", "users": [{"uuid": "` + hInteropUUID + `"}], "transport": {"type": "quic"}, ` + serverTLS, `"type": "vless", "uuid": "` + hInteropUUID + `", "transport": {"type": "quic"}, ` + clientTLS},
		{"shadowquic", `"type": "shadowquic", "users": [{"username": "u", "password": "p"}], "jls_upstream": {"address": "` + upstream + `", "server_name": "www.example.com"}`,
			`"type": "shadowquic", "username": "u", "password": "p", "server_name": "www.example.com", "alpn": ["h3"]`},
	} {
		t.Run(protocol.name, func(t *testing.T) {
			t.Parallel()
			serverPort := hJuicityFreePort(t)
			hStartInteropBox(t, `{"log": {"disabled": true},
				"inbounds": [{`+protocol.server+`, "listen": "127.0.0.1", "listen_port": `+strconv.Itoa(serverPort)+`}], "outbounds": [{"type": "direct"}]}`, nil)
			relayPort, cut := hStartCutRelay(t, serverPort)
			mixedPort := hFreeTCPPort(t)
			hStartInteropBox(t, `{"log": {"disabled": true},
				"inbounds": [{"type": "mixed", "listen": "127.0.0.1", "listen_port": `+strconv.Itoa(mixedPort)+`}],
				"outbounds": [{`+protocol.client+`, "server": "127.0.0.1", "server_port": `+strconv.Itoa(relayPort)+`}]}`, nil)
			client := socks.NewClient(N.SystemDialer, M.ParseSocksaddrHostPort("127.0.0.1", uint16(mixedPort)), socks.Version5, "", "")
			try := func(timeout time.Duration) error {
				ctx, cancel := context.WithTimeout(context.Background(), timeout)
				defer cancel()
				conn, err := client.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr(echo))
				if err != nil {
					return err
				}
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(timeout))
				if _, err = conn.Write([]byte("ping")); err != nil {
					return err
				}
				_, err = io.ReadFull(conn, make([]byte, 4))
				return err
			}
			require.NoError(t, try(5*time.Second))
			require.NoError(t, try(5*time.Second))
			cut()
			started := time.Now()
			require.Error(t, try(time.Second), "the flow was not cut")
			require.Eventually(t, func() bool { return try(time.Second) == nil }, quicsilence.Timeout+5*time.Second, 10*time.Millisecond)
			t.Log("back after ", time.Since(started).Round(time.Millisecond))
			require.NoError(t, try(time.Second))
		})
	}
}

// A name asked through a QUIC proxy whose flow was cut is answered late, but within its query: the DNS
// client leaves its silent UDP flow, and the proxy its silent connection.
func TestH_DNSLeavesASilentProxyConnection(t *testing.T) {
	certPEM, keyPEM := hSelfSignedPEM(t)
	nameserver, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	server := &mDNS.Server{PacketConn: nameserver, Handler: mDNS.HandlerFunc(func(w mDNS.ResponseWriter, query *mDNS.Msg) {
		w.WriteMsg(new(mDNS.Msg).SetReply(query))
	})}
	go server.ActivateAndServe()
	t.Cleanup(func() { server.Shutdown() })
	serverPort := hJuicityFreePort(t)
	hStartInteropBox(t, `{"log": {"disabled": true}, "inbounds": [{"type": "hysteria2", "users": [{"password": "secret"}],
		"tls": {"enabled": true, "alpn": ["h3"], "certificate": [`+hJuicityJSON(certPEM)+`], "key": [`+hJuicityJSON(keyPEM)+`]},
		"listen": "127.0.0.1", "listen_port": `+strconv.Itoa(serverPort)+`}], "outbounds": [{"type": "direct"}]}`, nil)
	relayPort, cut := hStartCutRelay(t, serverPort)
	dnsPort := hJuicityFreePort(t)
	hStartInteropBox(t, `{"log": {"disabled": true},
		"dns": {"servers": [{"type": "udp", "server": "127.0.0.1", "server_port": `+strconv.Itoa(nameserver.LocalAddr().(*net.UDPAddr).Port)+`, "detour": "proxy"}]},
		"inbounds": [{"type": "direct", "tag": "dns", "listen": "127.0.0.1", "listen_port": `+strconv.Itoa(dnsPort)+`, "network": "udp"}],
		"route": {"rules": [{"inbound": "dns", "action": "hijack-dns"}]},
		"outbounds": [{"type": "hysteria2", "tag": "proxy", "password": "secret", "server": "127.0.0.1", "server_port": `+strconv.Itoa(relayPort)+`,
			"tls": {"enabled": true, "server_name": "example.com", "alpn": ["h3"], "insecure": true}}]}`, nil)
	client := &mDNS.Client{Timeout: 12 * time.Second}
	ask := func(name string) error {
		response, _, err := client.Exchange(new(mDNS.Msg).SetQuestion(name, mDNS.TypeA), "127.0.0.1:"+strconv.Itoa(dnsPort))
		if err == nil && response.Rcode != mDNS.RcodeSuccess {
			return errors.New(mDNS.RcodeToString[response.Rcode])
		}
		return err
	}
	require.NoError(t, ask("before.example."))
	cut()
	started := time.Now()
	require.NoError(t, ask("after.example."))
	t.Log("answered after ", time.Since(started).Round(time.Millisecond))
}
