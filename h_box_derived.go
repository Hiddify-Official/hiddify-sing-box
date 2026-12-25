package box

import (
	"slices"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
)

// H: an outbound reference with parameters ({"tag": "wg", "peer": "home"}: a WireGuard peer, a Tailscale
// exit node) names an outbound derived from the one with the tag when the box is created, which goes
// through that very instance. A hot reload replaces outbounds one by one and does not know the derived
// ones, so a config that has any is started again instead.

var errDerivedOutbounds = E.New("hot reload cannot change: outbounds, rules or servers while an outbound reference has parameters")

func (s *Box) hUsesDerivedOutbounds(options *option.Options) bool {
	return s.outbound.HasDerived() || hasDerivedReference(options)
}

func hasDerivedReference(options *option.Options) bool {
	derived := func(references ...option.OutboundReference) bool {
		return slices.ContainsFunc(references, func(it option.OutboundReference) bool { return len(it.Parameters) > 0 })
	}
	inOptions := func(options any) bool {
		switch options := options.(type) {
		case *option.SelectorOutboundOptions:
			return derived(options.Outbounds...) || derived(options.Default)
		case *option.URLTestOutboundOptions:
			return derived(options.Outbounds...)
		case option.DialerOptionsWrapper:
			return derived(options.TakeDialerOptions().Detour)
		}
		return false
	}
	inRule := func(rule option.Rule) bool {
		return derived(rule.DefaultOptions.RouteOptions.Outbound, rule.DefaultOptions.BypassOptions.Outbound,
			rule.LogicalOptions.RouteOptions.Outbound, rule.LogicalOptions.BypassOptions.Outbound)
	}
	route := common.PtrValueOrDefault(options.Route)
	return common.Any(options.Outbounds, func(it option.Outbound) bool { return inOptions(it.Options) }) ||
		common.Any(options.Endpoints, func(it option.Endpoint) bool { return inOptions(it.Options) }) ||
		common.Any(common.PtrValueOrDefault(options.DNS).Servers, func(it option.DNSServerOptions) bool { return inOptions(it.Options) }) ||
		common.Any(route.Rules, inRule) || derived(route.Final) ||
		common.Any(route.RuleSet, func(it option.RuleSet) bool {
			return derived(it.RemoteOptions.DownloadDetour) || it.RemoteOptions.HTTPClient != nil && derived(it.RemoteOptions.HTTPClient.Detour) //nolint:staticcheck
		})
}
