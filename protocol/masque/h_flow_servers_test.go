package masque

import (
	"net"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestH_FlowServers(t *testing.T) {
	// net.IPv4 has the 16-byte form, which must not count as IPv6
	servers := flowServers(nil)(&net.UDPAddr{IP: net.IPv4(162, 159, 198, 2), Port: 4500})
	var addresses []string
	for _, server := range servers {
		addresses = append(addresses, server.String())
	}
	require.Equal(t, []string{"162.159.198.1:4500", "162.159.199.2:4500", "162.159.199.1:4500"}, addresses)
	servers = flowServers(nil)(&net.UDPAddr{IP: net.ParseIP("2606:4700:103::1"), Port: 443})
	require.Len(t, servers, 1)
	require.Equal(t, "[2606:4700:103::2]:443", servers[0].String())
}
