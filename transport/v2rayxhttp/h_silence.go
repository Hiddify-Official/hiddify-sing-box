package xhttp

import (
	"net/http/httptrace"
	"slices"
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go"
)

// Many proxied connections share a few HTTP connections, and one can die without a word: a filter
// drops its packets from some moment on, a NAT forgets it, the server restarts (HTTP/3). HTTP/2's
// ping notices after a minute, QUIC after 30 seconds, and until then each new proxied connection
// went into it and hung. An XHTTP server answers every request at once, so a request that nothing
// comes back for means that the connection is dead, or so slow that another one is better. New
// proxied connections go elsewhere then. The old connection is not closed while something runs on
// it: if it was only slow, that goes on.
const hSilenceTimeout = 8 * time.Second

var hSilenceStart = time.Now()

// hSilenceNow is never 0, and stands still while the device sleeps.
func hSilenceNow() int64 { return int64(time.Since(hSilenceStart)) + 1 }

// hSilence watches one HTTP/2 or HTTP/3 connection.
type hSilence struct {
	born    atomic.Int64
	asked   atomic.Int64 // when the first request went out that nothing came back for yet
	heard   atomic.Int64 // when something last came
	quic    atomic.Pointer[quic.Conn]
	packets atomic.Uint64 // that quic had received by then
}

// request is called when a request got the connection.
func (s *hSilence) request(httptrace.GotConnInfo) {
	s.poll()
	if s.asked.Load() <= s.heard.Load() {
		s.asked.Store(hSilenceNow())
	}
}

func (s *hSilence) received() { s.heard.Store(hSilenceNow()) }

// poll asks a QUIC connection, which reads its socket itself, whether something came.
func (s *hSilence) poll() {
	if conn := s.quic.Load(); conn != nil {
		if packets := conn.ConnectionStats().PacketsReceived; s.packets.Swap(packets) != packets {
			s.received()
		}
	}
}

// silentSince is when it was asked what it did not answer in time, 0 when it is fine.
func (s *hSilence) silentSince() int64 {
	s.poll()
	asked := s.asked.Load()
	if asked > s.heard.Load() && hSilenceNow()-asked >= int64(hSilenceTimeout) {
		return asked
	}
	return 0
}

// hSilentConn is an XmuxConn that knows.
type hSilentConn interface {
	silentSince() int64
	isNewer(moment int64) bool
}

func (c *DefaultDialerClient) silentSince() int64 {
	if c.httpVersion == "1.1" { // the downloads have connections of their own
		since, _ := c.hUploads.silentSince()
		return since
	}
	return c.silence.silentSince()
}

// isNewer tells whether the client was made, or heard something, after moment. Over HTTP/1.1 that is
// for all of its upload connections.
func (c *DefaultDialerClient) isNewer(moment int64) bool {
	if c.httpVersion == "1.1" {
		_, heard := c.hUploads.silentSince()
		return heard >= moment
	}
	return max(c.silence.born.Load(), c.silence.heard.Load()) >= moment
}

// hTakeOutSilent takes the silent clients out, and those that nothing came from since either: what
// cut one connection mostly cut all of them, and each would cost a proxied connection to find out.
// The caller holds m.mtx.
func (m *XmuxManager) hTakeOutSilent() {
	var since int64
	for _, client := range m.xmuxClients {
		if conn, ok := client.XmuxConn.(hSilentConn); ok {
			since = max(since, conn.silentSince())
		}
	}
	if since == 0 {
		return
	}
	m.xmuxClients = slices.DeleteFunc(m.xmuxClients, func(client *XmuxClient) bool {
		if conn, ok := client.XmuxConn.(hSilentConn); !ok || conn.isNewer(since) {
			return false
		}
		client.NotUsed.Store(true)
		client.maybeClose()
		return true
	})
}
