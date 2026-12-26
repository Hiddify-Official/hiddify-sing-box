package xhttp

import "github.com/sagernet/sing-box/option"

// hMaxHeaderBytes is how much of headers the server takes. Where the uploads are in headers or cookies
// that has to be a whole post: Xray's client sends 1 MB in them unless sc_max_each_post_bytes is set,
// and Xray's own server refuses it. Base64 makes 4 bytes of 3, and each part has a name.
func hMaxHeaderBytes(options *option.V2RayXHTTPOptions) int {
	const usual = 8192
	switch options.GetNormalizedUplinkDataPlacement() {
	case option.PlacementHeader, option.PlacementCookie:
		return usual + int(options.GetNormalizedScMaxEachPostBytes().To)*3/2
	}
	return usual
}
