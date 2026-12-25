package finalmask

import (
	"context"
	"errors"
	"net"

	"github.com/sagernet/sing-box/hiddify/mend"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

// MendMask repairs the packets a line loses, under any UDP protocol (see hiddify/mend). Both ends need it, with the
// same password.
type MendMask struct {
	Password string `json:"password"`
}

func (c *MendMask) BuildUdpmask() (internet.UDPMask, error) {
	if c.Password == "" {
		return nil, errors.New("missing password")
	}
	return mendMask{c.Password}, nil
}

type mendMask struct{ password string }

func (m mendMask) WrapPacketConnClient(_ context.Context, conn net.PacketConn, _ *xnet.Destination, _ *internet.MaskDialer) (net.PacketConn, error) {
	return mend.NewConn(conn, m.password, false)
}

func (m mendMask) WrapPacketConnServer(_ context.Context, conn net.PacketConn) (net.PacketConn, error) {
	return mend.NewConn(conn, m.password, true)
}
