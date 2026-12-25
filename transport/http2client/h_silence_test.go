package http2client

import (
	"context"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mux "github.com/sagernet/sing-mux"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
)

// hLineConn loses what is written while dead, as when a NAT forgot the connection.
type hLineConn struct {
	net.Conn
	dead, closed atomic.Bool
}

func (c *hLineConn) Write(p []byte) (int, error) {
	if c.dead.Load() {
		return len(p), nil
	}
	return c.Conn.Write(p)
}

func (c *hLineConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

// New streams leave a connection that went silent, which closes with its last stream; one that is only quiet is kept.
func TestH_NewStreamsLeaveASilentConnection(t *testing.T) {
	timeout := mux.HSilenceTimeout
	mux.HSilenceTimeout = 300 * time.Millisecond
	defer func() { mux.HSilenceTimeout = timeout }()
	var access sync.Mutex
	var conns []*hLineConn
	line := func(i int) *hLineConn {
		access.Lock()
		defer access.Unlock()
		require.Greater(t, len(conns), i)
		return conns[i]
	}
	client := NewClient(Config{}, func(context.Context) (net.Conn, bool, error) {
		local, remote := net.Pipe()
		go new(http2.Server).ServeConn(remote, &http2.ServeConnOpts{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.(http.Flusher).Flush()
			buffer := make([]byte, 64)
			for {
				n, err := r.Body.Read(buffer)
				if err != nil {
					return
				}
				w.Write(buffer[:n])
				w.(http.Flusher).Flush()
			}
		})})
		conn := &hLineConn{Conn: local}
		access.Lock()
		defer access.Unlock()
		conns = append(conns, conn)
		return conn, true, nil
	})
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	open := func() *StreamConn {
		request := hTestRequest()
		request.Method = http.MethodPost
		stream, _, err := client.Open(ctx, request)
		require.NoError(t, err)
		return stream
	}
	echo := func(stream *StreamConn) {
		_, err := stream.Write([]byte("ping"))
		require.NoError(t, err)
		_, err = io.ReadFull(stream, make([]byte, 4))
		require.NoError(t, err)
	}
	waits := open()
	echo(waits)
	time.Sleep(mux.HSilenceTimeout + 100*time.Millisecond)
	quiet := open()
	echo(quiet)
	quiet.Close()
	require.Len(t, conns, 1, "a connection that is only quiet is kept")

	time.Sleep(50 * time.Millisecond) // the server's last frames come first
	line(0).dead.Store(true)
	_, err := waits.Write([]byte("lost"))
	require.NoError(t, err)
	time.Sleep(mux.HSilenceTimeout + 100*time.Millisecond)
	next := open()
	echo(next)
	next.Close()
	line(1)
	require.False(t, line(0).closed.Load(), "its stream may still get an answer")
	waits.Close()
	require.Eventually(t, line(0).closed.Load, 5*time.Second, 10*time.Millisecond)
}
