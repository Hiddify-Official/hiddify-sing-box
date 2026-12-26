package box_test

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
)

// hInteropXHTTPOptions are XHTTP options as Xray and as we name them.
type hInteropXHTTPOptions struct{ name, xray, singBox string }

// XHTTP with the session, the sequence number and the data where an Xray config may put them, in
// both directions.
func TestH_XrayXHTTPPlacements(t *testing.T) {
	echoAddress := hStartEcho(t)
	for _, binary := range hXrayBinaries(t) {
		version := hXrayVersion(t, binary)
		for _, variant := range []hInteropXHTTPOptions{
			{"query", `"sessionPlacement": "query", "sessionIDPlacement": "query", "seqPlacement": "query"`, `"session_placement": "query", "seq_placement": "query"`},
			{"header", `"sessionPlacement": "header", "sessionIDPlacement": "header", "seqPlacement": "header"`, `"session_placement": "header", "seq_placement": "header"`},
			{"cookie", `"sessionPlacement": "cookie", "sessionIDPlacement": "cookie", "seqPlacement": "cookie"`, `"session_placement": "cookie", "seq_placement": "cookie"`},
			{"seq alone", `"seqPlacement": "query"`, `"seq_placement": "query"`},
			{"data in headers", `"uplinkDataPlacement": "header", "scMaxEachPostBytes": 4000, "scMinPostsIntervalMs": 1`, `"uplink_data_placement": "header", "sc_min_posts_interval_ms": 1`},
			{"data in cookies", `"uplinkDataPlacement": "cookie", "scMaxEachPostBytes": 4000, "scMinPostsIntervalMs": 1`, `"uplink_data_placement": "cookie", "sc_min_posts_interval_ms": 1`},
			{"GET", `"uplinkHTTPMethod": "GET", "uplinkDataPlacement": "header", "scMaxEachPostBytes": 4000, "scMinPostsIntervalMs": 1`, `"uplink_http_method": "GET", "uplink_data_placement": "header", "sc_min_posts_interval_ms": 1`},
		} {
			xray, singBox := `"mode": "packet-up", "path": "/xh", `+variant.xray, `"type": "xhttp", "mode": "packet-up", "path": "/xh", `+variant.singBox
			t.Run(version+"/"+variant.name, func(t *testing.T) {
				hXrayBothWays(t, binary, echoAddress, "vless", `"id": "`+hInteropUUID+`"`, `, "encryption": "none"`, `"uuid": "`+hInteropUUID+`"`,
					`"network": "xhttp", "xhttpSettings": {`+xray+`}`, `, "transport": {`+singBox+`}`)
			})
		}
	}
}

// VMess over TLS with the default security. Our client used "zero" there, which Xray took out.
func TestH_XrayVMessTLS(t *testing.T) {
	echoAddress := hStartEcho(t)
	certPEM, keyPEM := hSelfSignedPEM(t)
	directory := t.TempDir()
	certPath, keyPath := filepath.Join(directory, "cert.pem"), filepath.Join(directory, "key.pem")
	require.NoError(t, os.WriteFile(certPath, []byte(certPEM), 0o600))
	require.NoError(t, os.WriteFile(keyPath, []byte(keyPEM), 0o600))
	for _, binary := range hXrayBinaries(t) {
		t.Run(hXrayVersion(t, binary), func(t *testing.T) {
			xrayPort := hFreeTCPPort(t)
			hStartXray(t, binary, `{
				"log": {"loglevel": "warning"},
				"inbounds": [{"listen": "127.0.0.1", "port": `+strconv.Itoa(xrayPort)+`, "protocol": "vmess",
					"settings": {"clients": [{"id": "`+hInteropUUID+`"}]},
					"streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"certificates": [{"certificateFile": "`+certPath+`", "keyFile": "`+keyPath+`"}]}}}],
				"outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.0/8"]}]}}]
			}`, xrayPort)
			mixedPort := hFreeTCPPort(t)
			hStartInteropBox(t, `{
				"log": {"disabled": true},
				"inbounds": [{"type": "mixed", "listen": "127.0.0.1", "listen_port": `+strconv.Itoa(mixedPort)+`}],
				"outbounds": [{"type": "vmess", "server": "127.0.0.1", "server_port": `+strconv.Itoa(xrayPort)+`,
					"uuid": "`+hInteropUUID+`", "tls": {"enabled": true, "server_name": "example.com", "insecure": true}}]
			}`, nil)
			hEchoThroughSOCKS(t, mixedPort, echoAddress)
		})
	}
}

// An Xray client in gRPC's multi mode.
func TestH_XrayGRPCMultiMode(t *testing.T) {
	echoAddress := hStartEcho(t)
	for _, binary := range hXrayBinaries(t) {
		version := hXrayVersion(t, binary)
		for _, names := range [][2]string{{"TunService", "TunService"}, {"/my/path/TunMulti", "/my/path/Tun|TunMulti"}} {
			t.Run(version+"/"+names[1], func(t *testing.T) {
				hXrayClientToBox(t, binary, echoAddress, "vless", `"id": "`+hInteropUUID+`", "encryption": "none"`, `"uuid": "`+hInteropUUID+`"`,
					`"network": "grpc", "grpcSettings": {"serviceName": "`+names[0]+`", "multiMode": true}`, `, "transport": {"type": "grpc", "service_name": "`+names[1]+`"}`)
			})
		}
	}
}

func hXrayBothWays(t *testing.T, binary string, echoAddress string, protocol string, xrayUser string, xrayClientOnly string, singBoxUser string, stream string, singBoxMore string) {
	t.Run("xray to sing-box", func(t *testing.T) {
		hXrayClientToBox(t, binary, echoAddress, protocol, xrayUser+xrayClientOnly, singBoxUser, stream, singBoxMore)
	})
	t.Run("sing-box to xray", func(t *testing.T) {
		xrayPort := hFreeTCPPort(t)
		hStartXray(t, binary, `{
			"log": {"loglevel": "warning"},
			"inbounds": [{"listen": "127.0.0.1", "port": `+strconv.Itoa(xrayPort)+`, "protocol": "`+protocol+`",
				"settings": {"clients": [{`+xrayUser+`}], "decryption": "none"}, "streamSettings": {`+stream+`}}],
			"outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.0/8"]}]}}]
		}`, xrayPort)
		mixedPort := hFreeTCPPort(t)
		hStartInteropBox(t, `{
			"log": {"disabled": true},
			"inbounds": [{"type": "mixed", "listen": "127.0.0.1", "listen_port": `+strconv.Itoa(mixedPort)+`}],
			"outbounds": [{"type": "`+protocol+`", "server": "127.0.0.1", "server_port": `+strconv.Itoa(xrayPort)+`, `+singBoxUser+singBoxMore+`}]
		}`, nil)
		hEchoThroughSOCKS(t, mixedPort, echoAddress)
	})
}

func hXrayClientToBox(t *testing.T, binary string, echoAddress string, protocol string, xraySettings string, singBoxUser string, stream string, singBoxMore string) {
	serverPort := hFreeTCPPort(t)
	hStartInteropBox(t, `{
		"log": {"disabled": true},
		"inbounds": [{"type": "`+protocol+`", "listen": "127.0.0.1", "listen_port": `+strconv.Itoa(serverPort)+`,
			"users": [{`+singBoxUser+`}]`+singBoxMore+`}],
		"outbounds": [{"type": "direct"}]
	}`, nil)
	socksPort := hFreeTCPPort(t)
	hStartXray(t, binary, `{
		"log": {"loglevel": "warning"},
		"inbounds": [{"listen": "127.0.0.1", "port": `+strconv.Itoa(socksPort)+`, "protocol": "socks", "settings": {"udp": false}}],
		"outbounds": [{"protocol": "`+protocol+`", "settings": {"address": "127.0.0.1", "port": `+strconv.Itoa(serverPort)+`, `+xraySettings+`},
			"streamSettings": {`+stream+`}}]
	}`, socksPort)
	hEchoThroughSOCKS(t, socksPort, echoAddress)
}
