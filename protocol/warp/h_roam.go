package warp

import (
	"context"
	"errors"
	"net/netip"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/hiddify/portroam"
	M "github.com/sagernet/sing/common/metadata"
)

// WireGuard and AmneziaWG on a line that cuts each connection to WARP off after some 100 KB: the session moves
// between addresses of WARP all the time (package portroam). It needs a site of WARP with few machines, which the scanner
// tends to find, as such a site is a near one; with the others the data check fails, and another endpoint is taken.
//
// It costs a packet for each address that is tried and an entry in the router for some seconds. So it is used on a line
// that was seen to cut only, and in auto mode when MASQUE, which needs none of it, did not connect.

// roamProbeServer answers the probes.
var roamProbeServer = M.SocksaddrFromNetIP(netip.MustParseAddrPort("1.1.1.1:53"))

// roamPause makes the packets of the data check slow enough for addresses to be found on the way.
const (
	roamPause = 5 // times dataCheckPause
	roamMoves = 3
)

// roamContext is the context of a new inner endpoint, and its Roamer when it has to roam.
func (w *WARPEndpoint) roamContext() (context.Context, *portroam.Roamer) {
	if w.mode == modeAuto && !w.modeFailed(modeMASQUE) || !w.scannerEnabled() || !w.scanStore().LineCuts() {
		return w.ctx, nil
	}
	roamer := new(portroam.Roamer)
	return portroam.ContextWith(w.ctx, roamer), roamer
}

// checkInner is checkData for the tunnel in use. One that moved between addresses already outlasts what the line allows
// one of them.
func (w *WARPEndpoint) checkInner(ctx context.Context, inner adapter.Outbound) error {
	roamer := w.roamer.Load()
	if roamer == nil {
		return checkData(ctx, inner)
	}
	err := checkDownload(ctx, inner)
	if ctx.Err() == nil && roamer.Moves() >= roamMoves && !roamer.NoWay() {
		return nil // also when the download paused: it does for a moment when several addresses are cut at once
	}
	if err != nil {
		return err
	}
	return outlasts(ctx, inner, dataCheckPause*roamPause)
}

// startRoaming makes the inner endpoint again, to roam, when err says that the line cut it off. It reports whether it
// did: once for a line, which is remembered.
func (w *WARPEndpoint) startRoaming(session *warpSession, err error) bool {
	var cut *cutError
	if !errors.As(err, &cut) || w.roamer.Load() != nil || !w.scannerEnabled() {
		return false
	}
	store := w.scanStore()
	store.SetLineCuts(true)
	store.Save()
	w.mtx.Lock()
	failover, address, port := session.failover, w.peerAddr, w.peerPort
	w.mtx.Unlock()
	if failover == nil {
		return false
	}
	replaced, err := w.replaceInner(session.done, failover.config, address, port)
	if err != nil {
		w.logger.ErrorContext(w.ctx, err)
	}
	return replaced && w.roamer.Load() != nil
}
