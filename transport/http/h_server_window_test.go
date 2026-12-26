package http

import (
	"context"
	"net"
	"testing"

	"github.com/sagernet/sing-box/hiddify/h2window"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/byteformats"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
)

// hServerHello is what a server says first: its settings, and by how much the connection's window grows.
func hServerHello(t *testing.T, options option.HTTP2Options) (settings map[http2.SettingID]uint32, grown uint32) {
	server := NewServer(ServerOptions{Logger: log.NewNOPFactory().Logger(), HTTP2: true, HTTP2Options: options})
	client, conn := net.Pipe()
	defer client.Close()
	go server.ServeConnection(context.Background(), conn, NewReader(conn), nil, M.Socksaddr{}, nil)
	go client.Write([]byte(http2.ClientPreface))
	framer := http2.NewFramer(client, client)
	settings = make(map[http2.SettingID]uint32)
	for range 2 {
		frame, err := framer.ReadFrame()
		require.NoError(t, err)
		switch frame := frame.(type) {
		case *http2.SettingsFrame:
			frame.ForeachSetting(func(setting http2.Setting) error {
				settings[setting.ID] = setting.Val
				return nil
			})
		case *http2.WindowUpdateFrame:
			return settings, frame.Increment
		}
	}
	return
}

// An upload to an HTTP/2 proxy or a MASQUE server got 1 MB in a round trip.
func TestH_ServerUploadWindow(t *testing.T) {
	defer func(enabled bool) { h2window.Enabled = enabled }(h2window.Enabled)
	h2window.Enabled = false
	settings, grown := hServerHello(t, option.HTTP2Options{})
	require.EqualValues(t, 4<<20, settings[http2.SettingInitialWindowSize])
	require.EqualValues(t, 16<<20, grown+65535)

	var own option.HTTP2Options
	own.ConnectionReceiveWindow = new(byteformats.MemoryBytes)
	require.NoError(t, own.ConnectionReceiveWindow.UnmarshalJSON([]byte(`"2MB"`)))
	_, grown = hServerHello(t, own)
	require.EqualValues(t, own.ConnectionReceiveWindow.Value(), grown+65535, "the config's window is kept")

	h2window.Enabled = true
	_, grown = hServerHello(t, option.HTTP2Options{})
	require.EqualValues(t, 1<<20, grown+65535, "a small device keeps Go's")
}
