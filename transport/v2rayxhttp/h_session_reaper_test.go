package xhttp

import (
	"context"
	"io"
	"net/http"
	"runtime"
	"testing"
	"time"

	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// A session without a download ends after a while, and none leaves goroutines that wait for that:
// each proxied connection had two of them for 30 seconds, also when it was over.
func TestH_XHTTPServerSessionTimeout(t *testing.T) {
	timeout := hSessionTimeout
	defer func() { hSessionTimeout = timeout }()
	server := hNewServer(t, `{"mode":"packet-up",`+hBase+`}`)
	before := runtime.NumGoroutine()
	for range 50 {
		server.upsertSession("kept")
		server.upsertSession(string(rune('a' + runtime.NumGoroutine()%20)))
	}
	require.Less(t, runtime.NumGoroutine(), before+5)

	hSessionTimeout = 50 * time.Millisecond
	require.Equal(t, http.StatusOK, hServe(server, hRequest("POST", "/xh/short/0", []byte("x"), 150)).Code)
	session, _ := server.sessions.Load("short")
	require.Eventually(t, func() bool { _, loaded := server.sessions.Load("short"); return !loaded }, 2*time.Second, 5*time.Millisecond)
	_, err := session.(*httpSession).uploadQueue.Read(make([]byte, 1))
	require.ErrorIs(t, err, io.EOF)
}

// The padding of a stream-up response ends with it.
func TestH_XHTTPServerStreamUpPaddingEnds(t *testing.T) {
	const content = `{"mode":"stream-up","path":"/xh"}`
	addr := hStartServer(t, hOptions(t, content), nil)
	transport, err := NewClient(context.Background(), N.SystemDialer, addr, hOptions(t, content), nil)
	require.NoError(t, err)
	defer transport.Close()
	before := runtime.NumGoroutine()
	for range 30 {
		hEcho(t, transport, []byte("hello")).Close()
	}
	require.Eventually(t, func() bool { return runtime.NumGoroutine() < before+10 }, 5*time.Second, 10*time.Millisecond)
}
