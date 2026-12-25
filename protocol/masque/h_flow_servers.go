package masque

import (
	"net"
	"net/netip"

	"github.com/sagernet/sing-box/hiddify/edgescan"
	"github.com/sagernet/sing-box/option"
)

// warpServers are WARP's servers for HTTP/3: those of the free devices, and of WARP+, which take the free ones too.
// The scanner knows only the first two of each family: more targets are a larger burst of probes.
var warpServers = []netip.Addr{
	netip.MustParseAddr("162.159.198.1"),
	netip.MustParseAddr("162.159.199.2"),
	netip.MustParseAddr("162.159.199.1"),
	netip.MustParseAddr("162.159.198.2"),
	netip.MustParseAddr("2606:4700:103::1"),
	netip.MustParseAddr("2606:4700:103::2"),
}

// flowServers is FlowServers of the tunnel: the other servers of WARP on the endpoint's port, which the scanner's
// options allow.
func flowServers(scanner *option.WARPScannerOptions) func(endpoint net.Addr) []net.Addr {
	return func(endpoint net.Addr) []net.Addr {
		current, ok := addrPortOf(endpoint)
		if !ok {
			return nil
		}
		current = netip.AddrPortFrom(current.Addr().Unmap(), current.Port()) // a net.UDPAddr has the long form of an IPv4 address
		var others []net.Addr
		for _, server := range warpServers {
			target := netip.AddrPortFrom(server, current.Port())
			if server.Is4() == current.Addr().Is4() && target != current && !edgescan.Excluded(scanner, target) {
				others = append(others, endpointAddr(target, false))
			}
		}
		return others
	}
}
