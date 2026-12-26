//H: tfogo_checklinkname0 also says that the build has -checklinkname=0; hiddify-core sets only that tag.

//go:build go1.27 && !http2legacy && (badlinkname || tfogo_checklinkname0)

package http

import (
	_ "net/http"
	_ "unsafe"
)

//go:linkname disableExtendedConnectProtocol net/http/internal/http2.disableExtendedConnectProtocol
var disableExtendedConnectProtocol bool

func init() {
	disableExtendedConnectProtocol = false
}
