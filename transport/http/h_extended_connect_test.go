//go:build badlinkname || tfogo_checklinkname0

package http

import (
	"testing"

	"github.com/sagernet/sing-box/option"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
)

// Go leaves extended CONNECT out of its server. Without it no MASQUE client gets in over HTTP/2.
func TestH_ServerExtendedConnect(t *testing.T) {
	settings, _ := hServerHello(t, option.HTTP2Options{})
	require.EqualValues(t, 1, settings[http2.SettingEnableConnectProtocol])
}
