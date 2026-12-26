package http2client

import (
	"os"
	"time"

	"github.com/sagernet/sing-box/hiddify/quicsilence"
	E "github.com/sagernet/sing/common/exceptions"
)

// A tunnel (CONNECT-IP) is one stream that carries everything. When its connection was cut without a
// word, there are no new streams to go elsewhere, as in h_silence.go: it stood still until TCP gave up,
// 26 seconds and more. So when it sent something and nothing came over the connection for a while, the
// server is asked with a PING, and one that does not answer that either ends the connection. An idle
// tunnel has no timer and sends nothing.
type hTunnelWatch struct {
	asked  time.Time // when the tunnel sent something after the last frame that came, zero: it waits for nothing
	due    bool      // hLook is going to run
	pinged bool      // since asked
}

func hTunnelQuiet() time.Duration { return quicsilence.Timeout / 2 }

// hTunnelSent is called for each write of a tunnel. cc.access is held.
func (cc *clientConn) hTunnelSent() {
	if !cc.tunnel.asked.IsZero() {
		return
	}
	cc.tunnel.asked = time.Now()
	if !cc.tunnel.due {
		cc.tunnel.due = true
		time.AfterFunc(hTunnelQuiet(), cc.hLook)
	}
}

// hTunnelHeard is called for each frame that came. cc.access is held.
func (cc *clientConn) hTunnelHeard() {
	cc.tunnel.asked, cc.tunnel.pinged = time.Time{}, false
}

func (cc *clientConn) hLook() {
	cc.access.Lock()
	if cc.err != nil || cc.tunnel.asked.IsZero() {
		cc.tunnel.due = false
		cc.access.Unlock()
		return
	}
	if cc.tunnel.pinged {
		cc.access.Unlock()
		cc.close(E.Cause(os.ErrDeadlineExceeded, "the server does not answer any more"))
		return
	}
	next := hTunnelQuiet() - time.Since(cc.tunnel.asked)
	if next <= 0 {
		cc.tunnel.pinged = true
		cc.queueControl(func(w *frameWriter) error { return w.WritePing(false, [8]byte{'q'}) })
		next = hTunnelQuiet()
	}
	time.AfterFunc(next, cc.hLook)
	cc.access.Unlock()
}
