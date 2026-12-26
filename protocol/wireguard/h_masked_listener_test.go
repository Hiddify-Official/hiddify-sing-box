package wireguard

import (
	"testing"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"

	"github.com/stretchr/testify/require"
)

// The masks of a client that has a port too, as many configs do, are on its way to the peer: "turn" and "udphop" have no
// other side, and such an endpoint never came up.
func TestH_MasksOfAClientWithAPort(t *testing.T) {
	for config, server := range map[string]bool{
		`{"listen_port": 51820, "finalmask": {"udp": [{"type": "udphop"}]}, "peers": [{"address": "192.0.2.1", "port": 1}]}`:   false,
		`{"listen_port": 51820, "finalmask": {"udp": [{"type": "salamander"}]}, "peers": [{"public_key": "a"}]}`:               true,
		`{"finalmask": {"udp": [{"type": "salamander"}]}, "peers": [{"public_key": "a"}]}`:                                     false,
		`{"listen_port": 51820, "peers": [{"public_key": "a"}]}`:                                                               false,
		`{"listen_port": 51820, "finalmask": {"udp": [{"type": "xdns"}]}, "peers": [{"public_key": "a"}, {"address": "a.b"}]}`: false,
	} {
		var options option.WireGuardEndpointOptions
		require.NoError(t, json.Unmarshal([]byte(config), &options), config)
		require.Equal(t, server, isMaskedServer(options), config)
	}
}
