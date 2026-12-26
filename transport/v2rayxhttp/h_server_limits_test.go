package xhttp

import "testing"

// A client whose posts have 1 MB of data in their headers, as Xray's by default, reaches the server.
func TestH_XHTTPServerTakesLargeHeaders(t *testing.T) {
	const placement = `{"mode":"packet-up",` + hBase + `,"uplink_data_placement":"header","uplink_data_key":"X-Data"`
	for _, alpn := range []string{"h2", "http/1.1"} {
		serverTLS, clientTLS := hNewTLSPair(t, []string{alpn})
		addr := hStartServer(t, hOptions(t, placement+`}`), serverTLS)
		hRoundTrip(t, hOptions(t, placement+`,"sc_max_each_post_bytes":1000000}`), clientTLS, addr, hPayloads(t, 1500000)...)
	}
}
