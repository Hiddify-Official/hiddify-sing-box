package wireguard

import (
	"context"
	"net"
	"net/netip"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

var _ adapter.OutboundWithPreferredRoutes = (*Outbound)(nil)

func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[option.LegacyWireGuardOutboundOptions](registry, C.TypeLegacyWireGuard, NewOutbound)
}

type Outbound struct {
	outbound.Adapter
	endpoint *Endpoint
}

func NewOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.LegacyWireGuardOutboundOptions) (adapter.Outbound, error) {
	outbound := &Outbound{
		Adapter: outbound.NewAdapterWithDialerOptions(C.TypeWireGuard, tag, append(options.Network.Build(), N.NetworkICMP), options.DialerOptions), //H: network was ignored
	}
	if options.Detour.Tag != "" && options.GSO {
		return nil, E.New("gso is conflict with detour")
	}
	endpointOptions := option.WireGuardEndpointOptions{
		System:        options.SystemInterface,
		Name:          options.InterfaceName,
		MTU:           options.MTU,
		Address:       options.LocalAddress,
		PrivateKey:    options.PrivateKey,
		Workers:       options.Workers,
		DialerOptions: options.DialerOptions,
	}
	if len(options.Peers) == 0 {
		endpointOptions.Peers = []option.WireGuardPeer{{
			Address:      options.Server,
			Port:         options.ServerPort,
			PublicKey:    options.PeerPublicKey,
			PreSharedKey: options.PreSharedKey,
			Reserved:     options.Reserved,
		}}
	}
	for i, peer := range options.Peers {
		if len(peer.AllowedIPs) == 0 {
			return nil, E.New("missing allowed ips for peer ", i)
		}
		endpointOptions.Peers = append(endpointOptions.Peers, option.WireGuardPeer{
			Address:      peer.Server,
			Port:         peer.ServerPort,
			PublicKey:    peer.PublicKey,
			PreSharedKey: peer.PreSharedKey,
			AllowedIPs:   option.LegacyListable[netip.Prefix](peer.AllowedIPs),
			Reserved:     peer.Reserved,
		})
	}
	endpoint, err := newEndpoint(ctx, router, logger, tag, endpointOptions)
	if err != nil {
		return nil, err
	}
	endpoint.deviceOptions.Handler = nil // an outbound takes nothing that comes in
	outbound.endpoint = endpoint
	return outbound, nil
}

func (o *Outbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	return o.endpoint.Start(stage, scope)
}

func (o *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	return o.endpoint.DialContext(ctx, network, destination)
}

func (o *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return o.endpoint.ListenPacket(ctx, destination)
}

func (o *Outbound) PreferredDomain(metadata *adapter.InboundContext, domain string) bool {
	return false
}

func (o *Outbound) PreferredAddress(metadata *adapter.InboundContext, address netip.Addr) bool {
	return o.endpoint.PreferredAddress(metadata, address)
}

func (o *Outbound) PreMatchFlow(network string, destination netip.Addr) adapter.PreMatchAction {
	if o.endpoint.PreferredAddress(nil, destination) {
		return adapter.PreMatchFlow
	}
	return adapter.PreMatchContinue
}
