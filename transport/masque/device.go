package masque

import (
	"context"
	"net/netip"
	"time"

	wgTun "github.com/sagernet/sing-box/hiddify/tundevice"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
)

type Device interface {
	wgTun.Device
	N.Dialer
	Start() error
}

type DeviceOptions struct {
	Context      context.Context
	Logger       logger.ContextLogger
	Handler      tun.Handler
	UDPTimeout   time.Duration
	CreateDialer func(interfaceName string) N.Dialer
	Name         string
	MTU          uint32
	Address      []netip.Prefix
	// TCPCongestion is what a TCP connection of the stack sends with; nil: BBR.
	TCPCongestion func(peer netip.Addr) string
}

func NewDevice(options DeviceOptions) (Device, error) {
	return newStackDevice(options)
}
