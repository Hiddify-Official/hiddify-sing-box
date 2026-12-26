package masterdns

import (
	"strings"

	"github.com/sagernet/sing-box/option"
)

// usePool reports whether the client's queries go through the smart pool: unless smart_pool is false,
// or a resolver is a range of addresses, which only the client's own scan takes. The client keeps
// four sockets for all resolvers, which some filters silence after a few queries.
func usePool(options option.MasterDNSOptions) bool {
	for _, resolver := range options.Resolvers {
		if strings.Contains(resolver, "/") && !strings.Contains(resolver, "://") {
			return options.SmartPool.IsEnabled()
		}
	}
	return options.SmartPool.IsEnabledOr(true)
}
