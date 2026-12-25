package option

import (
	E "github.com/sagernet/sing/common/exceptions"
)

// cloudflareConnectIP is Cloudflare's own CONNECT-IP protocol, WARP's.
const cloudflareConnectIP = "cf-connect-ip"

// OmitsCapsuleContextID reports whether the packets in capsules (HTTP/2, HTTP/1.1, and HTTP/3 without
// datagrams) go without the context ID. disable_capsule_context_id says so. capsule_include_context_id, its
// name with the opposite meaning until sing-box 1.15.0-beta.5, is still read. With neither, only
// Cloudflare's protocol leaves the ID out: WARP over HTTP/2 answers the handshake either way, but
// carries no packet that has one.
func (o MASQUEClientEndpointOptions) OmitsCapsuleContextID() (bool, error) {
	if o.CapsuleIncludeContextID != nil {
		if *o.CapsuleIncludeContextID && o.DisableCapsuleContextID {
			return false, E.New("disable_capsule_context_id conflicts with capsule_include_context_id")
		}
		return !*o.CapsuleIncludeContextID, nil
	}
	return o.DisableCapsuleContextID || o.Protocol == cloudflareConnectIP, nil
}
