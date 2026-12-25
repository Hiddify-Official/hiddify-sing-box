package option

import (
	"github.com/sagernet/sing/common/json"
)

// LegacyDERPServer is a server of Tailcat's derp_servers as sing-box wrote it until 1.15.0-beta.5, which
// replaced it with the common server and tls fields. A config that has one still loads, and means what it
// meant: the addresses are dialed for the host, and cert_name is a name in the certificate or, after
// "sha256-raw:", its fingerprint.
type LegacyDERPServer struct {
	Host     string `json:"host"`
	IPv4     string `json:"ipv4,omitempty"`
	IPv6     string `json:"ipv6,omitempty"`
	DERPPort uint16 `json:"derp_port,omitempty"`
	STUNPort uint16 `json:"stun_port,omitempty"`
	CertName string `json:"cert_name,omitempty"`
}

// parseLegacyDERPServer returns nil for an object without a host.
func parseLegacyDERPServer(content []byte) (*LegacyDERPServer, error) {
	var fields struct {
		Host json.RawMessage `json:"host"`
	}
	if json.Unmarshal(content, &fields) != nil || len(fields.Host) == 0 {
		return nil, nil
	}
	server := new(LegacyDERPServer)
	return server, json.UnmarshalDisallowUnknownFields(content, server)
}
