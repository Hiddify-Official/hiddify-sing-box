package finalmask

import (
	"context"
	"net"

	"github.com/sagernet/sing-box/common/portrotate"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// asksResolvers reports whether the only UDP sockets under the masks are those of xdns to its
// resolvers.
func (m *Masks) asksResolvers() bool {
	if len(m.udp) == 0 {
		return false
	}
	_, isXDNS := m.udp[len(m.udp)-1].(*selfDialingXDNS)
	return isXDNS
}

// rotatePorts has the sockets to the resolvers of xdns change their local port every few queries,
// past filters that silence a flow of DNS queries (see portrotate): Xray keeps one for each resolver.
func rotatePorts(dial DialFunc, listen ListenPacketFunc) (DialFunc, ListenPacketFunc) {
	return func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
			if N.NetworkName(network) != N.NetworkUDP {
				return dial(ctx, network, destination)
			}
			ctx = context.WithoutCancel(ctx) // the next sockets are made long after this dial
			return portrotate.NewConn(0, func() (net.Conn, error) { return dial(ctx, network, destination) })
		}, func(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
			ctx = context.WithoutCancel(ctx)
			return portrotate.New(0, func() (net.PacketConn, error) { return listen(ctx, destination) })
		}
}
