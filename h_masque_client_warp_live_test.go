//go:build with_masque

package box_test

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/cloudflare"
	"github.com/sagernet/sing-box/protocol/masque"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// The masque-client endpoint, sing-box's own, to WARP over HTTP/2: WARP carries no packet whose capsule has a
// context ID, so with Cloudflare's protocol it is left out unless asked for (OmitsCapsuleContextID).
func TestH_WARPLiveMASQUEClientHTTP2(t *testing.T) {
	if os.Getenv("HIDDIFY_WARP_E2E") == "" {
		t.Skip("HIDDIFY_WARP_E2E is not set")
	}
	api := cloudflare.NewCloudflareApiDetour(t.Context(), N.SystemDialer)
	wireGuardKey, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	device, err := api.CreateProfileLicense(t.Context(), wireGuardKey.String(), "")
	require.NoError(t, err)
	config, err := masque.EnrollWARP(t.Context(), api, device.Token, device.ID)
	require.NoError(t, err)

	keyDER, err := base64.StdEncoding.DecodeString(config.PrivateKey)
	require.NoError(t, err)
	key, err := x509.ParseECPrivateKey(keyDER)
	require.NoError(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(0), NotBefore: time.Now(), NotAfter: time.Now().Add(24 * time.Hour)}
	certificate, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	pemOf := func(kind string, content []byte) string {
		return strconv.Quote(string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: content})))
	}
	hWARPTrace(t, `"endpoints": [{
			"type": "masque-client", "tag": "warp", "server": "`+config.EndpointH2V4+`", "server_port": 443, "version": 2,
			"protocol": "cf-connect-ip", "http2_connect_mode": "plain", "path": "/",
			"headers": {"Host": "cloudflareaccess.com", "cf-connect-proto": "cf-connect-ip", "pq-enabled": "false", "User-Agent": ""},
			"address": ["`+config.IPv4+`/32"], "mtu": 1280,
			"tls": {"enabled": true, "server_name": "consumer-masque.cloudflareclient.com", "insecure": true,
				"client_certificate": `+pemOf("CERTIFICATE", certificate)+`, "client_key": `+pemOf("EC PRIVATE KEY", keyDER)+`}
		}]`)
}
