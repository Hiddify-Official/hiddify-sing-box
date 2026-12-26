package listener

import (
	"net"

	"github.com/sagernet/sing-box/hiddify/finalmask"
	E "github.com/sagernet/sing/common/exceptions"
)

// hMask puts the udp masks of the inbound on its socket.
func (l *Listener) hMask(conn net.PacketConn) (net.PacketConn, error) {
	if l.listenOptions.FinalMask.IsEmpty() {
		return l.hMendUDP(conn)
	}
	masks, err := finalmask.Build(l.listenOptions.FinalMask)
	if err != nil {
		conn.Close()
		return nil, E.Cause(err, "finalmask")
	}
	masked, err := masks.WrapPacketConnServer(conn)
	if err != nil {
		conn.Close()
		return nil, E.Cause(err, "finalmask")
	}
	l.hPackets = masked
	return l.hMendUDP(masked)
}
