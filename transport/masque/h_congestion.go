package masque

import (
	"net/netip"

	"github.com/sagernet/sing-box/hiddify/tcpcc"
)

// What TCP inside the tunnel sends with. Over HTTP/3 the packets travel in datagrams, which get lost, and BBR got
// 20 times what Cubic did where 2 % are. Over HTTP/2 they are a TCP stream, which loses none: there BBR was slower
// than Cubic, by 5 to 35 % at 60 ms.

func (s *session) tcpCongestion() string {
	if s.datagrams == nil {
		return "cubic"
	}
	return tcpcc.Default
}

// TCPCongestion is for a connection of the client.
func (c *Client) TCPCongestion(netip.Addr) string {
	if current := c.activeSession(); current != nil {
		return current.tcpCongestion()
	}
	return tcpcc.Default
}

// TCPCongestion is for a connection with the client at this address.
func (s *Server) TCPCongestion(peer netip.Addr) string {
	s.access.RLock()
	defer s.access.RUnlock()
	if current := s.addresses[peer.Unmap()]; current != nil {
		return current.tcpCongestion()
	}
	return tcpcc.Default
}

// tcpCongestion is for the connections in a tunnel of WARP.
func (e *Tunnel) tcpCongestion() string {
	e.mtx.Lock()
	defer e.mtx.Unlock()
	if e.conn != nil && e.conn.http2 {
		return "cubic"
	}
	return tcpcc.Default
}
