package wireguard

import (
	"net"

	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/hiddify/finalmask"
	E "github.com/sagernet/sing/common/exceptions"
)

// maskedListener is what an endpoint with finalmask and listen_port listens with: the masks go on its
// own socket, as on an inbound's. Without a port they are the outbound dialer's, which makes a
// connection to the peer: nobody could reach the endpoint.
type maskedListener struct {
	*dialer.DefaultDialer
	masks *finalmask.Masks
}

func (l *maskedListener) WrapPacketConn(conn net.PacketConn) (net.PacketConn, error) {
	masked, err := l.masks.WrapPacketConnServer(conn)
	if err != nil {
		return nil, E.Cause(err, "finalmask")
	}
	return masked, nil
}
