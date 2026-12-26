package kcp

import "testing"

// The window counts the memory of the segments, not what is in them, and is no larger than of use.
func TestH_SendingWindow(t *testing.T) {
	for name, test := range map[string]struct {
		config Config
		want   uint32
	}{
		"xdns":     {Config{Mtu: 130, Tti: 50, UplinkCapacity: 50, CwndMultiplier: 1, MaxSendingWindow: 2 << 20}, 2 << 10},
		"default":  {Config{Mtu: 1350, Tti: 50, UplinkCapacity: 5, CwndMultiplier: 1, MaxSendingWindow: 2 << 20}, 2 * (5 << 20 / 1350 / 20)},
		"fast":     {Config{Mtu: 1350, Tti: 50, UplinkCapacity: 50, CwndMultiplier: 1, MaxSendingWindow: 2 << 20}, 2 << 20 / 1350},
		"slow":     {Config{Mtu: 1350, Tti: 50, UplinkCapacity: 1, CwndMultiplier: 1, MaxSendingWindow: 2 << 20}, smallSending},
		"small":    {Config{Mtu: 1350, Tti: 50, UplinkCapacity: 5, CwndMultiplier: 1, MaxSendingWindow: 64 << 10}, 64 << 10 / 1350},
		"multiple": {Config{Mtu: 1350, Tti: 50, UplinkCapacity: 5, CwndMultiplier: 20, MaxSendingWindow: 2 << 20}, 2 << 20 / 1350},
	} {
		if size := test.config.GetSendingBufferSize(); size != test.want {
			t.Errorf("%s: %d segments, want %d", name, size, test.want)
		}
	}
}
