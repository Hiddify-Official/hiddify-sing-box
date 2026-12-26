package xhttp

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"sync/atomic"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// hStartHTTP1 serves an echo server that closes connections idle for a tenth of a second, as CDNs
// and nginx do after a minute, and answers each upload with body.
func hStartHTTP1(t *testing.T, body []byte) (address M.Socksaddr, uploads *atomic.Int64) {
	t.Helper()
	uploads = new(atomic.Int64)
	xhttpServer := hNewServer(t, `{"mode":"packet-up","path":"/xh"}`)
	server := &http.Server{
		IdleTimeout: 100 * time.Millisecond,
		Handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			xhttpServer.ServeHTTP(writer, request)
			if request.Method == http.MethodPost {
				uploads.Add(1)
				writer.Write(body)
			}
		}),
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go server.Serve(listener)
	t.Cleanup(func() { server.Close() })
	return M.SocksaddrFromNet(listener.Addr()), uploads
}

// An upload after the server closed the idle upload connection went into the closed connection, and
// the proxied connection hung.
func TestH_HTTP1UploadAfterTheServerClosedTheConnection(t *testing.T) {
	address, _ := hStartHTTP1(t, nil)
	transport, err := NewClient(context.Background(), N.SystemDialer, address, hOptions(t, `{"mode":"packet-up","path":"/xh"}`), nil)
	require.NoError(t, err)
	defer transport.Close()
	conn, err := transport.DialContext(context.Background())
	require.NoError(t, err)
	defer conn.Close()
	timeout := time.AfterFunc(10*time.Second, func() { conn.Close() })
	defer timeout.Stop()
	reply := make([]byte, 5)
	for range 3 {
		_, err = conn.Write([]byte("hello"))
		require.NoError(t, err)
		_, err = io.ReadFull(conn, reply)
		require.NoError(t, err, "the upload got lost")
		time.Sleep(300 * time.Millisecond)
	}
}

// The answers to a long upload have to be read, or the server stops at the ones it cannot write.
func TestH_HTTP1UploadAnswersAreRead(t *testing.T) {
	address, uploads := hStartHTTP1(t, make([]byte, 1<<20))
	client := hDialerClient(t, "1.1")
	client.dialUploadConn = func(ctx context.Context) (net.Conn, error) { return net.Dial("tcp", address.String()) }
	defer client.Close()
	done := make(chan error, 1)
	go func() {
		for i := range 50 {
			seq := fmt.Sprint(i)
			if err := client.PostPacket(context.Background(), "http://"+address.String()+"/xh/session/"+seq, "session", seq, bytes.NewReader([]byte("x")), 1); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	go func() { // somebody has to take the uploads
		conn, err := http.Get("http://" + address.String() + "/xh/session?x_padding=" + string(bytes.Repeat([]byte("X"), 150)))
		if err == nil {
			io.Copy(io.Discard, conn.Body)
		}
	}()
	require.Eventually(t, func() bool { return uploads.Load() == 50 }, 10*time.Second, 10*time.Millisecond)
	require.NoError(t, <-done)
}

// An upload that was sent and not answered goes again over another connection.
func TestH_HTTP1LostUploadIsSentAgain(t *testing.T) {
	address, uploads := hStartHTTP1(t, nil)
	client := hDialerClient(t, "1.1")
	client.dialUploadConn = func(ctx context.Context) (net.Conn, error) { return net.Dial("tcp", address.String()) }
	defer client.Close()
	// a used connection whose server takes the upload and closes without an answer
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			conn.Read(make([]byte, 4096))
			conn.Close()
		}
	}()
	dead, err := net.Dial("tcp", listener.Addr().String())
	require.NoError(t, err)
	client.hUploads.put(hNewUploadConn(dead, &client.hUploads))
	err = client.PostPacket(context.Background(), "http://"+address.String()+"/xh/session/0", "session", "0", bytes.NewReader([]byte("x")), 1)
	require.NoError(t, err)
	require.EqualValues(t, 1, uploads.Load())
}

// Not more than hUploadWindow is under way, and a small upload does not wait behind a big one.
func TestH_HTTP1UploadWindow(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	var dials atomic.Int32
	accepted := make(chan net.Conn, 100)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go io.Copy(io.Discard, conn) // takes everything, answers nothing
			accepted <- conn
		}
	}()
	client := hDialerClient(t, "1.1")
	client.dialUploadConn = func(ctx context.Context) (net.Conn, error) {
		dials.Add(1)
		return net.Dial("tcp", listener.Addr().String())
	}
	defer client.Close()
	url := "http://" + listener.Addr().String() + "/xh/session/0"
	var wrote atomic.Int32
	post := func(size int) {
		ctx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{WroteRequest: func(httptrace.WroteRequestInfo) { wrote.Add(1) }})
		client.PostPacket(ctx, url, "session", "0", bytes.NewReader(make([]byte, size)), int64(size))
	}
	for range 10 {
		go post(500_000)
		time.Sleep(20 * time.Millisecond)
	}
	require.EqualValues(t, 4, wrote.Load(), "the window has room for four")
	require.EqualValues(t, 4, dials.Load(), "each has a connection of its own")
	conn := <-accepted
	conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))
	require.Eventually(t, func() bool { return wrote.Load() == 5 }, 2*time.Second, 10*time.Millisecond, "an answer makes room")
	require.EqualValues(t, 4, dials.Load(), "in the connection that is free")
}
