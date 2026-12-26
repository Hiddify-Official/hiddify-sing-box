package shadowquic

import "github.com/sagernet/sing-box/hiddify/quicsilence"

// hSilence is what a connection keeps to be left when its server does not answer any more, see
// quicsilence.
type hSilence struct {
	poll    quicsilence.Poll
	retired bool // it closes with its last stream
}

// hLeave reports whether new streams should not go over the connection. The caller holds the client's
// connAccess.
func (c *clientQUICConnection) hLeave() bool {
	if !c.hSilence.poll.Leave(c.quicConn.ConnectionStats().PacketsReceived) {
		return false
	}
	c.access.Lock()
	c.hSilence.retired = true
	closed := c.streams == 0 && c.markClosedLocked()
	c.access.Unlock()
	if closed {
		c.closeTransport()
	}
	return true
}
