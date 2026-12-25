//go:build with_masque

package warp

import (
	"testing"

	"github.com/sagernet/sing-box/option"

	"github.com/stretchr/testify/require"
)

// The block hiddify-core gives each WARP profile must not turn off what gets MASQUE through a filter.
func TestH_MASQUEDefaults(t *testing.T) {
	for _, block := range []*option.WARPMASQUEOptions{nil, {Enabled: true}, {Enabled: true, MASQUEConnectOptions: option.MASQUEConnectOptions{DataCheck: &option.MASQUEDataCheckOptions{Enabled: true}}}} {
		options := masqueOptions(option.WARPEndpointOptions{MASQUE: block})
		require.Equal(t, "auto", options.Opener)
		require.Equal(t, masqueServerNames, append([]string{options.ServerName}, options.ServerNames...))
		require.Equal(t, "www.cloudflare.com", options.ServerName, "WARP's own is blocked on some lines, and hangs")
		require.True(t, options.DataCheck.Enabled)
	}
	own := &option.WARPMASQUEOptions{Enabled: true, ServerName: "example.com", MASQUEConnectOptions: option.MASQUEConnectOptions{Opener: "off", DataCheck: &option.MASQUEDataCheckOptions{}}}
	options := masqueOptions(option.WARPEndpointOptions{MASQUE: own})
	require.Equal(t, "off", options.Opener)
	require.Empty(t, options.ServerNames)
	require.False(t, options.DataCheck.Enabled)
	require.Empty(t, own.ServerNames, "the config itself stays as it is")
}
