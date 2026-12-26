package xhttp

import (
	"context"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// hCutDialer dials connections that can be cut: from then on nothing arrives and nothing fails.
type hCutDialer struct {
	N.Dialer
	access sync.Mutex
	conns  []*hCutConn
}

func (d *hCutDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := d.Dialer.DialContext(ctx, network, destination)
	if err != nil {
		return nil, err
	}
	cut := &hCutConn{Conn: conn, closed: make(chan struct{})}
	d.access.Lock()
	d.conns = append(d.conns, cut)
	d.access.Unlock()
	return cut, nil
}

func (d *hCutDialer) cut() int {
	d.access.Lock()
	defer d.access.Unlock()
	for _, conn := range d.conns {
		conn.isCut.Store(true)
	}
	return len(d.conns)
}

type hCutConn struct {
	net.Conn
	isCut  atomic.Bool
	closed chan struct{}
	once   sync.Once
}

func (c *hCutConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if c.isCut.Load() {
		<-c.closed
		return 0, net.ErrClosed
	}
	return n, err
}

func (c *hCutConn) Write(p []byte) (int, error) {
	if c.isCut.Load() {
		return len(p), nil
	}
	return c.Conn.Write(p)
}

func (c *hCutConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

// When all connections to the server die without a word, new proxied connections work again after
// hSilenceTimeout: not after a minute (HTTP/2), 30 seconds (HTTP/3) or never (HTTP/1.1 uploads),
// and not after one timeout for each of the shared connections.
func TestH_SilentConnectionsAreNotUsed(t *testing.T) {
	for _, alpn := range []string{"http/1.1", "h2", "h3"} {
		t.Run(alpn, func(t *testing.T) {
			t.Parallel()
			const content = `{"mode":"packet-up",` + hBase + `}`
			serverTLS, clientTLS := hNewTLSPair(t, []string{alpn})
			var addr M.Socksaddr
			if alpn == "h3" {
				serverTLS, clientTLS = hNewHTTP3Pair(t)
				addr = hStartPacketServer(t, hOptions(t, content), serverTLS)
			} else {
				addr = hStartServer(t, hOptions(t, content), serverTLS)
			}
			dialer := &hCutDialer{Dialer: N.SystemDialer}
			transport, err := NewClient(context.Background(), dialer, addr, hOptions(t, content), clientTLS)
			require.NoError(t, err)
			defer transport.Close()
			for range 12 { // through every shared connection
				hEcho(t, transport, []byte("hello")).Close()
			}
			require.Greater(t, dialer.cut(), 2)
			started := time.Now()
			for {
				if err := hTryEcho(transport, time.Second); err == nil {
					break
				}
				require.Less(t, time.Since(started), hSilenceTimeout+4*time.Second)
			}
			require.Greater(t, time.Since(started), hSilenceTimeout/2, "the connections were not cut")
		})
	}
}

func hTryEcho(transport interface {
	DialContext(ctx context.Context) (net.Conn, error)
}, timeout time.Duration,
) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	conn, err := transport.DialContext(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	result := make(chan error, 2)
	go func() {
		conn.Write([]byte("hello"))
		_, err := io.ReadFull(conn, make([]byte, 5))
		result <- err
	}()
	select {
	case err = <-result:
		return err
	case <-ctx.Done():
		return fmt.Errorf("no echo: %w", ctx.Err())
	}
}
