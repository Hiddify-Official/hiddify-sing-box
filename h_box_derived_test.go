package box_test

import (
	"context"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func hTwoPeerConfig(t *testing.T, lazy string, final string) string {
	key := func() wgtypes.Key {
		key, err := wgtypes.GeneratePrivateKey()
		require.NoError(t, err)
		return key
	}
	return `{
		` + hQuiet + `,
		"endpoints": [{"type": "wireguard", "tag": "wg"` + lazy + `, "address": "10.9.0.2/32", "private_key": "` + key().String() + `", "peers": [
			{"tag": "first", "address": "127.0.0.1", "port": 9, "public_key": "` + key().PublicKey().String() + `"},
			{"tag": "second", "address": "127.0.0.1", "port": 10, "public_key": "` + key().PublicKey().String() + `"}
		]}],
		"outbounds": [
			{"type": "selector", "tag": "select", "outbounds": [{"tag": "wg", "peer": "second"}, {"tag": "wg", "peer": "first"}, "direct"]},
			{"type": "direct", "tag": "direct"}
		],
		"route": {"final": ` + final + `}
	}`
}

// A peer of a WireGuard endpoint is an outbound of its own when it is named with the endpoint, also when
// the endpoint is lazy; the first peer is the endpoint itself. A hot reload, which does not know the derived
// outbounds, leaves such a config alone.
func TestH_WireGuardPeerReference(t *testing.T) {
	for _, lazy := range []string{"", `, "lazy": true`} {
		config := hTwoPeerConfig(t, lazy, `"select"`)
		instance, ctx, _, err := hNewBox(t, config)
		require.NoError(t, err)
		require.NoError(t, instance.Start())
		selector := hOutbound(t, instance, "select").(adapter.OutboundGroup)
		require.Equal(t, []string{"wg[peer=second]", "wg", "direct"}, selector.All())
		derived := hOutbound(t, instance, "wg[peer=second]")
		require.Equal(t, []string{"wg"}, derived.Dependencies())
		require.Contains(t, derived.Network(), N.NetworkTCP)

		options := hParseOptions(t, ctx, config)
		result, err := instance.HotReloadWithResult(context.Background(), &options)
		require.NoError(t, err, "nothing changed")
		require.True(t, result.IsEmpty())
		options = hParseOptions(t, ctx, strings.Replace(config, `"final": "select"`, `"final": "direct"`, 1))
		_, err = instance.HotReloadWithResult(context.Background(), &options)
		require.ErrorContains(t, err, "hot reload cannot change")
		require.NoError(t, instance.Close())
	}
	_, _, _, err := hNewBox(t, hTwoPeerConfig(t, "", `{"tag": "wg", "peer": "third"}`))
	require.ErrorContains(t, err, "WireGuard peer not found: third")
}
