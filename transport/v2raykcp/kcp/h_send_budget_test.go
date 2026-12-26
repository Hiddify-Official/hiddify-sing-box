package kcp

import (
	"testing"

	"github.com/sagernet/sing/common"
)

// With little memory many uploads share one budget, each can always send something, and all is given back.
func TestH_SendBudget(t *testing.T) {
	previous := common.LowMemory
	t.Cleanup(func() { common.SetLowMemory(previous) })
	fill := func(lowMemory bool) (total int64, least uint32) {
		common.SetLowMemory(lowMemory)
		before := waiting.Load()
		least = ^uint32(0)
		var workers []*SendingWorker
		for range 20 {
			worker := NewSendingWorker(&Connection{Config: &Config{Mtu: 1350, Tti: 50, UplinkCapacity: 5, DownlinkCapacity: 20, CwndMultiplier: 1, MaxSendingWindow: 2 << 20}})
			for worker.Push(newPayload(1332)) {
			}
			workers = append(workers, worker)
			least = min(least, worker.window.Len())
		}
		total = waiting.Load() - before
		for i, worker := range workers {
			if i%2 == 0 {
				worker.ProcessReceivingNext(worker.nextNumber)
			}
			worker.Release()
		}
		if left := waiting.Load() - before; left != 0 {
			t.Fatal(left, " bytes are never given back")
		}
		return
	}
	if total, least := fill(true); total > sendBudget+20*sendWindowLeast*2048 || least < sendWindowLeast {
		t.Fatal(total, " bytes wait, the smallest window has ", least)
	}
	if total, _ := fill(false); total < 20*(2<<20) {
		t.Fatal("only ", total, " bytes wait where there is memory")
	}
}
