package wireguard

import (
	"time"
)

// Opening the link's sockets fails while the new network has no usable interface yet, or their port is
// taken. Upstream then leaves the link down until the next pause: the endpoint is not idle, and a rebind
// of a link that does not run opens nothing. The failure is remembered here, and the next connection or
// network change tries again.

// linkRetryInterval keeps connections made while there is no network from opening the sockets each time.
const linkRetryInterval = time.Second

func (w *Endpoint) linkResult(err error) {
	if err != nil {
		w.linkFailedAt.Store(time.Now().UnixNano())
	} else {
		w.linkFailedAt.Store(0)
	}
}

// linkFailed reports whether the link is down because its sockets could not be opened.
func (w *Endpoint) linkFailed() bool {
	return w.linkFailedAt.Load() != 0
}

// linkRetryDue reports whether it is time for a connection to try them again.
func (w *Endpoint) linkRetryDue() bool {
	failedAt := w.linkFailedAt.Load()
	return failedAt != 0 && time.Since(time.Unix(0, failedAt)) >= linkRetryInterval
}
