package xhttp

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"testing"
	"time"

	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// The requests of Xray 26.12.22's client: without the slash at the end when nothing follows in the
// path, and data in headers or cookies without a length or a mark.
func TestH_XHTTPServerTakesXrayUploads(t *testing.T) {
	for _, testCase := range []struct {
		name, options, method, url string
		prepare                    func(request *http.Request)
		body                       []byte
	}{
		{"session and seq in the query", `"session_placement":"query","seq_placement":"query"`, "POST", "/xh?x_session=sid&x_seq=0", nil, []byte("hello")},
		{"session in the path, seq in the query", `"seq_placement":"query"`, "POST", "/xh/sid?x_seq=0", nil, []byte("hello")},
		{"header", `"uplink_data_placement":"header"`, "POST", "/xh/sid/0", func(request *http.Request) {
			request.Header.Set("X-Data-0", "aGVs")
			request.Header.Set("X-Data-1", "bG8")
		}, nil},
		{"cookie with GET", `"uplink_data_placement":"cookie","uplink_http_method":"GET"`, "GET", "/xh/sid/0", func(request *http.Request) {
			request.AddCookie(&http.Cookie{Name: "x_data_0", Value: "aGVsbG8"})
		}, nil},
		{"header, to a server without uplink_data_placement", ``, "GET", "/xh/sid/0", func(request *http.Request) {
			request.Header.Set("X-Data-0", "aGVsbG8")
		}, nil},
		{"another method", ``, "PUT", "/xh/sid/0", nil, []byte("hello")},
		{"OPTIONS", ``, "OPTIONS", "/xh/sid/0", nil, []byte("hello")},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			options := testCase.options
			if options != "" {
				options += ","
			}
			server := hNewServer(t, `{"mode":"packet-up",`+options+hBase+`}`)
			request := hRequest(testCase.method, testCase.url, testCase.body, 150)
			if testCase.prepare != nil {
				testCase.prepare(request)
			}
			require.Equal(t, http.StatusOK, hServe(server, request).Code)
			session, loaded := server.sessions.Load("sid")
			require.True(t, loaded)
			buffer := make([]byte, 16)
			n, err := session.(*httpSession).uploadQueue.Read(buffer)
			require.NoError(t, err)
			require.Equal(t, "hello", string(buffer[:n]))
		})
	}
}

// A browser's preflight is answered, and is not an upload.
func TestH_XHTTPServerPreflight(t *testing.T) {
	server := hNewServer(t, `{"mode":"packet-up",`+hBase+`}`)
	request := hRequest("OPTIONS", "/xh/sid/0", nil, -1)
	request.Header.Set("Access-Control-Request-Method", "POST")
	require.Equal(t, http.StatusOK, hServe(server, request).Code)
	_, loaded := server.sessions.Load("sid")
	require.False(t, loaded)
}

// Uploads in headers or cookies arrive also with the default sizes, and whatever the server says.
func TestH_XHTTPUploadInHeadersAndCookies(t *testing.T) {
	for _, placement := range []string{"header", "cookie", "auto"} {
		for _, serverOptions := range []string{`"uplink_data_placement":"` + placement + `",`, ""} {
			if placement == "cookie" && serverOptions == "" {
				continue // Xray's server with auto looks for cookies under another name, too
			}
			t.Run(placement+"/server "+serverOptions, func(t *testing.T) {
				addr := hStartServer(t, hOptions(t, `{"mode":"packet-up",`+serverOptions+`"path":"/xh"}`), nil)
				client := hOptions(t, `{"mode":"packet-up","sc_min_posts_interval_ms":1,"uplink_data_placement":"`+placement+`","path":"/xh"}`)
				transport, err := NewClient(context.Background(), N.SystemDialer, addr, client, nil)
				require.NoError(t, err)
				defer transport.Close()
				conn, err := transport.DialContext(context.Background())
				require.NoError(t, err)
				defer conn.Close()
				payload := bytes.Repeat([]byte("hiddify!"), 4096)
				go conn.Write(payload)
				received := make([]byte, len(payload))
				done := make(chan error, 1)
				go func() {
					_, err := io.ReadFull(conn, received)
					done <- err
				}()
				select {
				case err = <-done:
				case <-time.After(5 * time.Second):
					t.Fatal("no echo")
				}
				require.NoError(t, err)
				require.True(t, bytes.Equal(payload, received))
			})
		}
	}
}

// session_id_table and session_id_length make the ID.
func TestH_XHTTPSessionID(t *testing.T) {
	options := hOptions(t, `{"mode":"packet-up","path":"/xh","session_id_table":"number","session_id_length":"12-14"}`)
	for range 20 {
		require.Regexp(t, `^[0-9]{12,14}$`, hSessionID(&options))
	}
	options = hOptions(t, `{"mode":"packet-up","path":"/xh"}`)
	require.Len(t, hSessionID(&options), 36)
}
