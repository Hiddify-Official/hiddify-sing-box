// Package quicbbr has QUIC connections send with BBR. quic-go's own algorithm (Cubic) takes each lost packet for
// congestion: with 2 % of the packets lost it sends about 1 Mbit/s on a line of 100. Only the sender's side counts,
// so a client changes what it uploads, also to a CDN, and a server what people download.
package quicbbr

import (
	"github.com/sagernet/quic-go"
	congestion_meta2 "github.com/sagernet/sing-quic/congestion_meta2"
)

// Use has conn, just made or accepted, send with BBR.
func Use(conn *quic.Conn) {
	conn.SetCongestionControl(congestion_meta2.NewBbrSenderWithProfile(conn.InitialPacketSize(), congestion_meta2.ProfileStandard))
}
