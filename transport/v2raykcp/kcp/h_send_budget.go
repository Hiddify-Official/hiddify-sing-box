package kcp

import (
	"sync/atomic"

	"github.com/sagernet/sing/common"
)

// Each connection keeps up to max_sending_window (2 MiB) that is sent and not acknowledged yet. mKCP has no congestion
// control, so an upload fills it at once: with twenty of them that was 60 MB, and a few ended the VPN of an iPhone, which
// has 50 MB for everything. So the connections share one budget, of sendBudgetSmall where memory is short.
// sendWindowLeast segments each keeps in any case, so that none stops.
const (
	sendBudget      = 8 << 20
	sendBudgetSmall = 5 << 20
	sendWindowLeast = 48
)

var waiting atomic.Int64 // bytes in the sending windows of all connections

func held(segment *DataSegment) int64 { return int64(segment.payload.Cap()) }

// mayWait reports whether a connection whose window has length segments may add one.
func mayWait(length uint32) bool {
	budget := int64(sendBudget)
	if common.LowMemory {
		budget = sendBudgetSmall
	}
	return length < sendWindowLeast || waiting.Load() < budget
}
