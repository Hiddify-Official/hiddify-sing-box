package kcp

import (
	"sync/atomic"

	"github.com/sagernet/sing/common"
)

// Each connection offers the other side a window of downlink_capacity for one tti, 1 MiB, and mKCP has no congestion
// control: it is filled at once. 16 downloads had 16 MiB on the way to the VPN of an iPhone, which has 50 MB for
// everything. With little memory the connections that receive share receiveBudget; receiveWindowLeast segments each
// keeps in any case. One that got no data for receiveRest milliseconds takes no part.
// Twice as much may be in memory: the window moves on when the data is read, before the app has it.
const (
	receiveBudget      = 2 << 20
	receiveWindowLeast = 32
	receiveRest        = 1000
)

var receiving atomic.Int32 // connections that take a part

// hReceived is called with the lock held, for each segment of data.
func (w *ReceivingWorker) hReceived() {
	w.lastData = w.conn.Elapsed()
	if !w.receives && !w.released {
		w.receives = true
		receiving.Add(1)
	}
}

// hRest is called with the lock held, when the acknowledgements go out and at the end.
func (w *ReceivingWorker) hRest(current uint32) {
	if w.receives && (w.released || current-w.lastData > receiveRest) {
		w.receives = false
		receiving.Add(-1)
	}
}

// hWindow is how many segments the other side may send now.
func (w *ReceivingWorker) hWindow() uint32 {
	if !common.LowMemory {
		return w.windowSize
	}
	share := receiveBudget / w.conn.Config.Mtu / uint32(max(1, receiving.Load()))
	return min(max(share, receiveWindowLeast), w.windowSize)
}
