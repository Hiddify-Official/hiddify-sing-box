package wireguard

import (
	"net"

	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/hiddify/finalmask"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
)

// maskedListener is what a server with finalmask listens with: the masks go on its own socket, as on an
// inbound's. Otherwise they are the outbound dialer's, which makes a connection to the peer: nobody could
// reach the endpoint.
type maskedListener struct {
	*dialer.DefaultDialer
	masks *finalmask.Masks
}

// isMaskedServer reports whether the masks are those of a server: it has a port, and its peers come to it.
// With the address of a peer the endpoint is a client, also with a port, as some configs have by habit:
// several masks have two sides, and "turn" and "udphop" none for a server.
func isMaskedServer(options option.WireGuardEndpointOptions) bool {
	return options.ListenPort != 0 && !options.FinalMask.IsEmpty() &&
		!common.Any(options.Peers, func(peer option.WireGuardPeer) bool { return peer.Address != "" })
}

func (l *maskedListener) WrapPacketConn(conn net.PacketConn) (net.PacketConn, error) {
	masked, err := l.masks.WrapPacketConnServer(conn)
	if err != nil {
		return nil, E.Cause(err, "finalmask")
	}
	return masked, nil
}
