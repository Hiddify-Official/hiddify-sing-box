package awg

import (
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// A tunnel whose packets a filter drops from some moment on, or whose NAT mapping is gone, stood still
// for good: AmneziaWG repeats its handshake from the same socket, on the same dead flow. The bind now
// connects again, from another port, when a peer that has to answer is silent for silentFor. The
// WireGuard endpoint does the same (sing-wireguard, h_handshake_rebind.go).
//
// WireGuard answers everything but a keepalive: a packet with data within 10 seconds, with a keepalive
// when there is nothing else to send, and a handshake at once. So silence after such a packet means
// that the flow is dead. It is looked at when the next packet goes out: no timer, and an idle tunnel
// stays as it is.
var (
	silentFor    = 20 * time.Second // the device starts a handshake after 15, which has 5 to be answered
	silentRepeat = 90 * time.Second // the least time between two new connections
)

var silenceStart = time.Now()

type hSilence struct {
	least   int          // size of the smallest packet that wants an answer
	asked   atomic.Int64 // when the first one went out that nothing came after, since silenceStart; 0: none
	renewed atomic.Int64 // when the bind connected again for it
	renew   func()       // set by a client
}

// silenceLeast is the size of the smallest packet with data: a keepalive has 32 bytes and the padding
// s4, data are padded to 16 bytes, and an IP packet has 20.
func silenceLeast(ipcConfig string) int {
	const keepalive, data = 32, 32
	for line := range strings.Lines(ipcConfig) {
		if value, isS4 := strings.CutPrefix(strings.TrimSpace(line), "s4="); isS4 {
			if s4, err := strconv.Atoi(value); err == nil {
				return keepalive + data + s4
			}
		}
	}
	return keepalive + data
}

// sent is called after packets went out.
func (s *hSilence) sent(packets [][]byte) {
	if s.renew == nil || s.least == 0 {
		return
	}
	now := int64(time.Since(silenceStart)) + 1 // never 0, and not moved by the clock
	if asked := s.asked.Load(); asked != 0 {
		last := s.renewed.Load()
		if now-asked >= int64(silentFor) && (last == 0 || now-last >= int64(silentRepeat)) && s.renewed.CompareAndSwap(last, now) {
			s.asked.Store(0)
			go s.renew() // the device sends with its locks held
		}
		return
	}
	for _, packet := range packets {
		if len(packet) >= s.least {
			s.asked.CompareAndSwap(0, now)
			return
		}
	}
}

func (s *hSilence) heard() { s.asked.Store(0) }

// watchSilence is called before the device starts.
func (d *Device) watchSilence() {
	bind, isBind := d.bind.(*bind_adapter)
	if !isBind {
		return // a server: its peers come to it
	}
	bind.silence.least = silenceLeast(d.ipcConfig)
	bind.silence.renew = func() {
		bind.logger.Debug("the peer does not answer, connecting to it from another port")
		if err := d.BindUpdate(); err != nil {
			bind.logger.Error("connect to the peer again: ", err)
		}
	}
}
