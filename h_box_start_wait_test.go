//go:build with_quic

package box_test

import (
	"context"
	"net"
	"strconv"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/hiddify/startwait"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// The first connections after a start go through a MASQUE tunnel that is still connecting. They were
// refused with "endpoint is not ready yet". With a server that is not there they fail as soon as
// the first attempt has, and after the first moments at once.
func TestH_MASQUEFirstConnectionsWait(t *testing.T) {
	certPEM, keyPEM := hSelfSignedPEM(t)
	certJSON, _ := json.Marshal(certPEM)
	keyJSON, _ := json.Marshal(keyPEM)
	echo := hStartEcho(t)
	_, echoPort, err := net.SplitHostPort(echo)
	require.NoError(t, err)
	port, err := strconv.Atoi(echoPort)
	require.NoError(t, err)
	serverPort := hFreeTCPPort(t)
	hStartInteropBox(t, `{
		"log": {"disabled": true},
		"endpoints": [{"type": "masque-server", "tag": "s", "listen": "127.0.0.1", "listen_port": `+strconv.Itoa(serverPort)+`, "version": [3],
			"address": ["10.8.0.1/24"], "users": [{"username": "u", "password": "p"}],
			"tls": {"enabled": true, "server_name": "example.com", "certificate": [`+string(certJSON)+`], "key": [`+string(keyJSON)+`]}}],
		"outbounds": [{"type": "direct", "tag": "d"}],
		"route": {"rules": [{"action": "route-options", "override_address": "127.0.0.1"}]}
	}`, nil)
	start := func(serverPort int) (dial func() error, status func() adapter.Status) {
		ctx, cancel := context.WithCancel(include.Context(context.Background()))
		t.Cleanup(cancel)
		options, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(`{
			"log": {"disabled": true},
			"endpoints": [{"type": "masque-client", "tag": "m", "server": "127.0.0.1", "server_port": `+strconv.Itoa(serverPort)+`, "version": 3,
				"username": "u", "password": "p", "tls": {"enabled": true, "server_name": "example.com", "insecure": true}}],
			"outbounds": [{"type": "direct"}]
		}`))
		require.NoError(t, err)
		instance, err := box.New(box.Options{Context: ctx, Options: options})
		require.NoError(t, err)
		t.Cleanup(func() { instance.Close() })
		require.NoError(t, instance.Start())
		outbound, loaded := instance.Outbound().Outbound("m")
		require.True(t, loaded)
		return func() error {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			conn, err := outbound.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddrHostPort("10.99.99.1", uint16(port)))
			if err == nil {
				conn.Close()
			}
			return err
		}, outbound.Status
	}
	dial, status := start(serverPort)
	require.NoError(t, dial())
	require.Equal(t, adapter.StatusReady, status())

	dial, status = start(hFreeTCPPort(t))
	require.Equal(t, adapter.StatusConnecting, status(), "the monitoring still sees that it is not up")
	started := time.Now()
	require.ErrorContains(t, dial(), "not ready")
	require.Less(t, time.Since(started), startwait.Limit+time.Second)
	time.Sleep(time.Until(started.Add(startwait.Limit)))
	started = time.Now()
	require.ErrorContains(t, dial(), "not ready")
	require.Less(t, time.Since(started), 100*time.Millisecond)
}
