package http

import (
	"net/http"

	"github.com/sagernet/sing-box/hiddify/h2window"

	"golang.org/x/net/http2"
)

// hServerWindows gives a server the upload windows of our other HTTP/2 servers, where the config sets none.
func hServerWindows(server *http2.Server) {
	config := h2window.ServerConfig(&http.HTTP2Config{
		MaxReceiveBufferPerConnection: int(server.MaxUploadBufferPerConnection),
		MaxReceiveBufferPerStream:     int(server.MaxUploadBufferPerStream),
	})
	server.MaxUploadBufferPerConnection = int32(config.MaxReceiveBufferPerConnection)
	server.MaxUploadBufferPerStream = int32(config.MaxReceiveBufferPerStream)
}
