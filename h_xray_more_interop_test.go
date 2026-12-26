package box_test

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
)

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
