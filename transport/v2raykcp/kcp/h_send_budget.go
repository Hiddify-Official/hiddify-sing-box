package kcp

import (
	"sync/atomic"

	"github.com/sagernet/sing/common"
)

// Each connection keeps up to max_sending_window (2 MiB) that is sent and not acknowledged yet. mKCP has no congestion
// control, so an upload fills it at once, and a few uploads ended the VPN of an iPhone, which has 50 MB for everything.
// With little memory the connections share sendBudget; sendWindowLeast segments each keeps in any case, so that none stops.
const (
	sendBudget      = 5 << 20
	sendWindowLeast = 48
)

var waiting atomic.Int64 // bytes in the sending windows of all connections

func held(segment *DataSegment) int64 { return int64(segment.payload.Cap()) }

// mayWait reports whether a connection whose window has length segments may add one.
func mayWait(length uint32) bool {
	return !common.LowMemory || length < sendWindowLeast || waiting.Load() < sendBudget
}
