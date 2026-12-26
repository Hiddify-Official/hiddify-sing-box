package http2client

import (
	"context"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/hiddify/quicsilence"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
)

// A tunnel ends soon after its connection was cut. One whose server only has nothing to say goes on.
func TestH_TunnelNoticesACutConnection(t *testing.T) {
	timeout := quicsilence.Timeout
	quicsilence.Timeout = 300 * time.Millisecond
	defer func() { quicsilence.Timeout = timeout }()
	var line atomic.Pointer[hLineConn]
	var written atomic.Int32
	client := NewClient(Config{}, func(context.Context) (net.Conn, bool, error) {
		local, remote := net.Pipe()
		go new(http2.Server).ServeConn(remote, &http2.ServeConnOpts{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.(http.Flusher).Flush()
			io.Copy(io.Discard, r.Body)
		})})
		conn := &hLineConn{Conn: local}
		line.Store(conn)
		return &hCountingConn{conn, &written}, true, nil
	})
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	request := hTestRequest()
	request.Method, request.HTunnel = http.MethodPost, true
	tunnel, _, err := client.Open(ctx, request)
	require.NoError(t, err)
	ended := make(chan struct{})
	tunnel.NotifyClose(func() { close(ended) })

	for range 10 {
		_, err = tunnel.Write([]byte("no answer"))
		require.NoError(t, err)
		time.Sleep(quicsilence.Timeout / 3)
	}
	time.Sleep(quicsilence.Timeout)
	before := written.Load()
	time.Sleep(3 * quicsilence.Timeout)
	require.Equal(t, before, written.Load(), "an idle tunnel sends nothing")
	select {
	case <-ended:
		t.Fatal("the server answered the pings")
	default:
	}

	line.Load().dead.Store(true)
	start := time.Now()
	_, err = tunnel.Write([]byte("lost"))
	require.NoError(t, err)
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("the tunnel did not notice")
	}
	require.GreaterOrEqual(t, time.Since(start), quicsilence.Timeout-10*time.Millisecond)
	require.True(t, line.Load().closed.Load())
}

type hCountingConn struct {
	*hLineConn
	written *atomic.Int32
}

func (c *hCountingConn) Write(p []byte) (int, error) {
	c.written.Add(1)
	return c.hLineConn.Write(p)
}
