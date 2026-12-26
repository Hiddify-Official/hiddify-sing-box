package kcp

import (
	"testing"

	"github.com/sagernet/sing/common"
)

// With little memory the connections that receive share one budget, one alone has its whole window, and one that ends
// or gets nothing any more gives its part back.
func TestH_ReceiveBudget(t *testing.T) {
	previous := common.LowMemory
	t.Cleanup(func() { common.SetLowMemory(previous) })
	common.SetLowMemory(true)
	before := receiving.Load()
	var workers []*ReceivingWorker
	config := &Config{Mtu: 1350, Tti: 50, UplinkCapacity: 5, DownlinkCapacity: 20, CwndMultiplier: 1, MaxSendingWindow: 2 << 20}
	for range 20 {
		worker := NewReceivingWorker(&Connection{Config: config, mss: 1332})
		workers = append(workers, worker)
	}
	if window := workers[0].hWindow(); window != config.GetReceivingInFlightSize() {
		t.Fatal("alone it has ", window)
	}
	var total uint32
	for _, worker := range workers {
		seg := NewDataSegment()
		seg.payload = newPayload(1332)
		worker.ProcessSegment(seg)
	}
	for _, worker := range workers {
		window := worker.hWindow()
		if window < receiveWindowLeast {
			t.Fatal("only ", window)
		}
		total += window
	}
	if total*config.Mtu > receiveBudget {
		t.Fatal(total*config.Mtu, " bytes may be on the way")
	}
	for i, worker := range workers {
		worker.Lock()
		if i%2 == 0 {
			worker.hRest(worker.lastData + receiveRest + 1)
		}
		worker.Unlock()
		worker.Release()
	}
	if left := receiving.Load() - before; left != 0 {
		t.Fatal(left, " still take a part")
	}
}
