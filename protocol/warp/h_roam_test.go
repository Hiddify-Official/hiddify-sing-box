package warp

import (
	"errors"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/hiddify/warpscan"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

// A session moves between addresses on the line that was seen to cut, not on others, and in auto mode only without MASQUE.
func TestH_RoamsOnTheLineThatCuts(t *testing.T) {
	newWARP := func(mode string, scanner bool) *WARPEndpoint {
		cache := &hFakeCacheFile{store: map[string]*adapter.SavedBinary{}}
		return hNewWARP(t, service.ContextWith[adapter.CacheFile](hTestContext(t), cache), option.WARPEndpointOptions{
			WARPConfig: hWARPConfig(t, hWARPConfigJSON), Mode: mode, Scanner: &option.WARPScannerOptions{Enabled: scanner},
		})
	}
	on := func(ep *WARPEndpoint, network string) { ep.ratedNetwork.Store(&warpscan.NetworkInfo{Name: network}) }
	roams := func(ep *WARPEndpoint) bool { _, roamer := ep.roamContext(); return roamer != nil }

	ep := newWARP(modeWireGuard, true)
	require.False(t, roams(ep), "nothing was cut")
	on(ep, "wifi/IR")
	ep.lineCuts(true)
	require.True(t, roams(ep))
	on(ep, "cellular/DE")
	require.False(t, roams(ep), "another network")
	ep.ratedNetwork.Store(nil)
	require.True(t, roams(ep), "it has no name yet")
	on(ep, "wifi/IR")
	ep.lineCuts(false) // a tunnel passed on one address
	require.False(t, roams(ep))

	// seen before the network had its name, which it gets with that
	ep.ratedNetwork.Store(nil)
	ep.lineCuts(true)
	on(ep, "wifi/IR")
	require.False(t, ep.afterNaming(nil, nil), "nothing roams yet")
	network, cuts := ep.scanStore().LineCuts()
	require.True(t, cuts)
	require.Equal(t, "wifi/IR", network)

	auto := newWARP(modeAuto, true)
	on(auto, "wifi/IR")
	auto.lineCuts(true)
	require.False(t, roams(auto), "MASQUE comes first")
	auto.failedModes.Store(modeMASQUE, struct{}{})
	require.True(t, roams(auto))

	without := newWARP(modeWireGuard, false)
	without.lineCuts(true)
	require.False(t, roams(without), "it needs the scanner")
}

// Only a tunnel that carried data and then stopped was cut off: one that never carried any says nothing about the line.
func TestH_IsCut(t *testing.T) {
	require.True(t, isCut(E.Cause(&cutError{errors.New("stalled")}, "check")))
	require.False(t, isCut(errors.New("nothing came through it")))
	require.False(t, isCut(nil))
}
