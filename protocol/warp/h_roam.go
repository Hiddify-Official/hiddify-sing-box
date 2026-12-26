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

// isCut reports whether err says that the line cut a tunnel off which carried data before.
func isCut(err error) bool {
	var cut *cutError
	return errors.As(err, &cut)
}

// lineCuts keeps what was seen of the line in use.
func (w *WARPEndpoint) lineCuts(cuts bool) {
	if !w.scannerEnabled() {
		return
	}
	store := w.scanStore()
	if _, known := store.LineCuts(); !cuts && !known {
		return
	}
	network := w.tunnelNetwork()
	w.cutUnnamed.Store(cuts && network == "") // afterNaming adds it
	store.SetLineCuts(network, cuts)
	if err := store.Save(); err != nil {
		w.logger.WarnContext(w.ctx, "WARP scanner: save that the line cuts: ", err)
	}
}

// onLineThatCuts reports whether the line in use is known to cut. While the network has no name yet, it is taken for
// the one that did, as the last way is: afterNaming looks again.
func (w *WARPEndpoint) onLineThatCuts() bool {
	if !w.scannerEnabled() {
		return false
	}
	network, cuts := w.scanStore().LineCuts()
	current := w.tunnelNetwork()
	return cuts && (network == "" || current == "" || network == current)
}

// roamContext is the context of a new inner endpoint, and its Roamer when it has to roam.
func (w *WARPEndpoint) roamContext() (context.Context, *portroam.Roamer) {
	if w.mode == modeAuto && !w.modeFailed(modeMASQUE) || !w.onLineThatCuts() {
		return w.ctx, nil
	}
	roamer := new(portroam.Roamer)
	return portroam.ContextWith(w.ctx, roamer), roamer
}

// afterNaming is called when the network has its name, after a start with the last way: a session that roams because
// of another network is made again without. It reports whether it did.
func (w *WARPEndpoint) afterNaming(session *warpSession, failover *warpFailover) bool {
	if w.cutUnnamed.Load() && w.tunnelNetwork() != "" {
		w.lineCuts(true)
	}
	if w.roamer.Load() == nil || w.onLineThatCuts() {
		return false
	}
	w.logger.InfoContext(w.ctx, "WARP: another network than the one that cut connections off: the session stays on one address")
	w.mtx.Lock()
	address, port := w.peerAddr, w.peerPort
	w.mtx.Unlock()
	replaced, err := w.replaceInner(session.done, failover.config, address, port)
	if err != nil {
		w.logger.ErrorContext(w.ctx, err)
	}
	return replaced
}

// checkInner is checkData for the tunnel in use. One that moved between addresses already outlasts what the line allows
// one of them. One that passes without moving shows that the line does not cut, or no longer.
func (w *WARPEndpoint) checkInner(ctx context.Context, inner adapter.Outbound) error {
	roamer := w.roamer.Load()
	if roamer == nil {
		err := checkData(ctx, inner)
		if err == nil && w.activeMode() != modeMASQUE {
			w.lineCuts(false)
		}
		return err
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
// did.
func (w *WARPEndpoint) startRoaming(session *warpSession, err error) bool {
	if !isCut(err) || w.roamer.Load() != nil || !w.scannerEnabled() {
		return false
	}
	w.lineCuts(true)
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
