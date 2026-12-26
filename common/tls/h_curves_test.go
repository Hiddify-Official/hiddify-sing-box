package tls

import (
	"context"
	stdtls "crypto/tls"
	"net"
	"net/http/httptest"
	"testing"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/logger"

	"github.com/stretchr/testify/require"
)

// A server without the post-quantum exchange takes X25519 in the first round trip.
func TestH_DefaultKeyShares(t *testing.T) {
	for _, curves := range [][]stdtls.CurveID{nil, {stdtls.X25519, stdtls.CurveP256}} {
		server := httptest.NewUnstartedServer(nil)
		server.TLS = &stdtls.Config{CurvePreferences: curves}
		server.StartTLS()
		defer server.Close()
		config, err := NewClient(context.Background(), logger.NOP(), "example.com", option.OutboundTLSOptions{Enabled: true, ServerName: "example.com", Insecure: true})
		require.NoError(t, err)
		conn, err := net.Dial("tcp", server.Listener.Addr().String())
		require.NoError(t, err)
		defer conn.Close()
		client, err := ClientHandshake(context.Background(), conn, config)
		require.NoError(t, err)
		state := client.ConnectionState()
		require.False(t, state.HelloRetryRequest)
		if curves == nil {
			require.Equal(t, stdtls.X25519MLKEM768, state.CurveID)
		}
	}
}
