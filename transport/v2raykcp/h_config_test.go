//go:build with_kcp

package v2raykcp

import (
	"testing"

	"github.com/sagernet/sing-box/hiddify/h2window"
	"github.com/sagernet/sing-box/option"

	"github.com/stretchr/testify/require"
)

func TestH_WindowsOnASmallDevice(t *testing.T) {
	defer func(enabled bool) { h2window.Enabled = enabled }(h2window.Enabled)
	for _, small := range []bool{false, true} {
		h2window.Enabled = small
		config, err := newConfig(option.V2RayKCPOptions{})
		require.NoError(t, err)
		if small {
			require.EqualValues(t, 512<<10, config.MaxSendingWindow)
		} else {
			require.EqualValues(t, 2<<20, config.MaxSendingWindow)
		}
		config, err = newConfig(option.V2RayKCPOptions{MaxSendingWindow: 1 << 20})
		require.NoError(t, err)
		require.EqualValues(t, 1<<20, config.MaxSendingWindow, "the config's is kept")

		config, err = newConfig(option.V2RayKCPOptions{UplinkCapacity: 50, DownlinkCapacity: 100})
		require.NoError(t, err)
		require.EqualValues(t, 50, config.UplinkCapacity)
		if small {
			require.EqualValues(t, 20, config.DownlinkCapacity)
		} else {
			require.EqualValues(t, 100, config.DownlinkCapacity)
		}
	}
}
