//go:build with_gvisor

package masque

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/hiddify/quicsilence"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// hCutDialer makes connections that are lost without a word by cut; those made after it work.
type hCutDialer struct {
	N.Dialer
	generation atomic.Int32
	dials      atomic.Int32
}

func (d *hCutDialer) cut() { d.generation.Add(1) }

func (d *hCutDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := N.SystemDialer.DialContext(ctx, network, destination)
	if err != nil {
		return nil, err
	}
	d.dials.Add(1)
	return &hCutConn{Conn: conn, dialer: d, generation: d.generation.Load(), closed: make(chan struct{})}, nil
}

type hCutConn struct {
	net.Conn
	dialer     *hCutDialer
	generation int32
	closed     chan struct{}
	isClosed   atomic.Bool
}

func (c *hCutConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if c.dialer.generation.Load() != c.generation {
		<-c.closed
		return 0, net.ErrClosed
	}
	return n, err
}

func (c *hCutConn) Write(b []byte) (int, error) {
	if c.dialer.generation.Load() != c.generation {
		return len(b), nil // into the socket's buffer
	}
	return c.Conn.Write(b)
}

func (c *hCutConn) Close() error {
	if c.isClosed.CompareAndSwap(false, true) {
		close(c.closed)
	}
	return c.Conn.Close()
}

// A tunnel over HTTP/2 without a stall watch leaves a connection that was cut, and keeps one whose
// server is there while the destination is not.
func TestH_HTTP2LeavesASilentConnection(t *testing.T) {
	timeout := quicsilence.Timeout
	quicsilence.Timeout = time.Second
	t.Cleanup(func() { quicsilence.Timeout = timeout })
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_ = http.NewResponseController(w).Flush()
		_, _ = io.Copy(io.Discard, r.Body)
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)
	dialer := &hCutDialer{Dialer: N.SystemDialer}
	tunnel := hInternetTunnel(t, &hInternet{}, func(options *TunnelOptions) {
		options.Mode = ModeHTTP2
		options.Dialer = dialer
		options.H2Endpoint = server.Listener.Addr().(*net.TCPAddr)
	})
	require.NoError(t, tunnel.Start(true))
	require.Eventually(t, tunnel.IsConnected, 5*time.Second, 10*time.Millisecond)

	conn, err := tunnel.ListenPacket(context.Background(), M.ParseSocksaddr("192.0.2.99:9"))
	require.NoError(t, err)
	defer conn.Close()
	send := func() {
		_, err := conn.WriteTo([]byte("anyone?"), net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.99:9")))
		require.NoError(t, err)
	}
	for range 30 {
		send()
		time.Sleep(100 * time.Millisecond)
	}
	require.EqualValues(t, 1, dialer.dials.Load(), "the server answered the pings")

	dialer.cut()
	start := time.Now()
	send()
	require.Eventually(t, func() bool { return dialer.dials.Load() == 2 && tunnel.IsConnected() }, 5*time.Second, 10*time.Millisecond)
	require.Greater(t, time.Since(start), quicsilence.Timeout/2)
}
