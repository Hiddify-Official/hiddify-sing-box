package dnstt

import (
	"fmt"

	multidns "github.com/hiddify/hmrd_multi_resolver_dns"
	dnstt "github.com/net2share/vaydns/client"
	"github.com/sagernet/sing-box/common/dnspool"
	"github.com/sagernet/sing-box/option"
)

type ResolverS struct {
	Resolver  dnstt.Resolver // the VayDNS form; no type for one only the pool can use (tcp://)
	Candidate dnspool.Candidate
}

// getConfigResolvers turns the resolver entries into VayDNS resolvers; "auto" is the built-in
// list shared by the DNS tunnels (common/dnspool), Soar's discovery candidates for
// smart_pool.discovery first.
func getConfigResolvers(options option.DnsttOptions) ([]ResolverS, error) {
	resolvers := []ResolverS{}
	for _, candidate := range dnspool.ExpandWith(options.Resolvers, options.SmartPool.DiscoveryOptions()) {
		resolver, err := getResolver(options, candidate.Address)
		if err != nil {
			return nil, fmt.Errorf("invalid resolver address %s: %w", candidate.Address, err)
		}
		resolvers = append(resolvers, ResolverS{Resolver: resolver, Candidate: candidate})
	}
	return resolvers, nil
}
func getResolver(options option.DnsttOptions, s string) (dnstt.Resolver, error) {
	config, err := multidns.ParseResolverURL(s) // adds the port when there is none
	if err != nil {
		return dnstt.Resolver{}, err
	}
	if err = dnspool.ValidateResolver(s); err != nil {
		return dnstt.Resolver{}, err
	}
	var resolverType dnstt.ResolverType
	switch config.Protocol {
	case multidns.ProtoDoH:
		resolverType = dnstt.ResolverTypeDOH
	case multidns.ProtoDoT:
		resolverType = dnstt.ResolverTypeDOT
	case multidns.ProtoUDP:
		resolverType = dnstt.ResolverTypeUDP
	default:
		return dnstt.Resolver{}, nil
	}
	resolver, err := dnstt.NewResolver(resolverType, config.Address)
	if err != nil {
		return resolver, err
	}
	resolver.UDPAcceptErrors = options.UdpAcceptErrors
	resolver.UDPSharedSocket = options.UdpSharedSocket
	if options.UdpTimeout != nil {
		resolver.UDPTimeout = options.UdpTimeout.Build()
	}
	if options.UdpWorkers != nil {
		resolver.UDPWorkers = *options.UdpWorkers
	}
	if options.UTLSClientHelloID != "" {
		resolver.UTLSClientHelloID = dnstt.UTLSLookup(options.UTLSClientHelloID)
	}
	return resolver, nil
}
