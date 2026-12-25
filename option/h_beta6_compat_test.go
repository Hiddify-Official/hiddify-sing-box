package option_test

import (
	"context"
	"testing"

	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"

	"github.com/stretchr/testify/require"
)

func hOptions(t *testing.T, content string) (option.Options, context.Context) {
	t.Helper()
	ctx := include.Context(context.Background())
	options, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(content))
	require.NoError(t, err)
	return options, ctx
}

// Outbounds are named by their tags in every place that also takes an object since 1.15.0-beta.6, and are
// written as they were read.
func TestH_StringOutboundReferences(t *testing.T) {
	const content = `{
		"outbounds": [
			{"type": "direct", "tag": "direct"},
			{"type": "socks", "tag": "proxy", "server": "192.0.2.1", "server_port": 1080, "detour": "direct"},
			{"type": "selector", "tag": "select", "outbounds": ["proxy", "direct"], "default": "direct"},
			{"type": "urltest", "tag": "auto", "outbounds": ["proxy", "direct"]}
		],
		"route": {
			"rules": [{"port": 53, "outbound": "direct"}],
			"rule_set": [{"type": "remote", "tag": "set", "url": "https://example.com/a.srs", "download_detour": "direct"}],
			"final": "select"
		}
	}`
	options, ctx := hOptions(t, content)
	require.Equal(t, "direct", options.Outbounds[1].Options.(*option.SOCKSOutboundOptions).Detour.Tag)
	selector := options.Outbounds[2].Options.(*option.SelectorOutboundOptions)
	require.Equal(t, []string{"proxy", "direct"}, option.OutboundTags(selector.Outbounds))
	require.Equal(t, "direct", selector.Default.Tag)
	require.Equal(t, option.OutboundReferences("proxy", "direct"), options.Outbounds[3].Options.(*option.URLTestOutboundOptions).Outbounds)
	require.Equal(t, "direct", options.Route.Rules[0].DefaultOptions.RouteOptions.Outbound.Tag)
	require.Equal(t, "select", options.Route.Final.Tag)
	written, err := json.MarshalContext(ctx, &options)
	require.NoError(t, err)
	require.JSONEq(t, content, string(written))
}

// capsule_include_context_id was replaced by its opposite.
func TestH_CapsuleIncludeContextID(t *testing.T) {
	for fields, omits := range map[string]bool{
		``:                                      false,
		`, "capsule_include_context_id": true`:  false,
		`, "capsule_include_context_id": false`: true,
		`, "disable_capsule_context_id": true`:  true,
		`, "protocol": "cf-connect-ip"`:         true,
		`, "protocol": "cf-connect-ip", "capsule_include_context_id": true`: false,
	} {
		content := `{"endpoints": [{"type": "masque-client", "tag": "m", "server": "192.0.2.1", "server_port": 443` + fields + `}]}`
		options, ctx := hOptions(t, content)
		omitted, err := options.Endpoints[0].Options.(*option.MASQUEClientEndpointOptions).OmitsCapsuleContextID()
		require.NoError(t, err)
		require.Equal(t, omits, omitted, fields)
		written, err := json.MarshalContext(ctx, &options)
		require.NoError(t, err)
		require.JSONEq(t, content, string(written))
	}
	include := true
	_, err := option.MASQUEClientEndpointOptions{DisableCapsuleContextID: true, CapsuleIncludeContextID: &include}.OmitsCapsuleContextID()
	require.ErrorContains(t, err, "conflicts")
}

// Tailcat's derp_servers had fields of their own.
func TestH_LegacyDERPServers(t *testing.T) {
	ctx := context.Background()
	for content, expected := range map[string]option.DERPServerOptions{
		`"derp.example.com"`: {ServerOptions: option.ServerOptions{Server: "derp.example.com"}},
		`{"host":"derp.example.com","ipv4":"192.0.2.1","ipv6":"2001:db8::1","derp_port":8443,"stun_port":3479,"cert_name":"cert.example.com"}`: {
			ServerOptions: option.ServerOptions{Server: "derp.example.com", ServerPort: 8443}, STUNPort: 3479,
			Legacy: &option.LegacyDERPServer{
				Host: "derp.example.com", IPv4: "192.0.2.1", IPv6: "2001:db8::1", DERPPort: 8443, STUNPort: 3479, CertName: "cert.example.com",
			},
		},
		`{"server":"derp.example.com","server_port":8443,"stun_port":3479}`: {
			ServerOptions: option.ServerOptions{Server: "derp.example.com", ServerPort: 8443}, STUNPort: 3479,
		},
	} {
		options, err := json.UnmarshalExtendedContext[option.TailcatDERPOptions](ctx, []byte(`{"derp_servers":[`+content+`]}`))
		require.NoError(t, err, content)
		require.Equal(t, expected, options.DERPServers[0])
		written, err := json.MarshalContext(ctx, options.DERPServers[0])
		require.NoError(t, err)
		require.JSONEq(t, content, string(written))
	}
	_, err := json.UnmarshalExtendedContext[option.DERPServerOptions](ctx, []byte(`{"host":"derp.example.com","derp_prot":1}`))
	require.Error(t, err, "a typo is still an error")
}
