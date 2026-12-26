package finalmask

import (
	"context"
	"net"
	"os"
	"sync"
	"time"

	"github.com/sagernet/sing-box/hiddify/h2window"
	"github.com/sagernet/sing/common"

	"github.com/hiddify/dynbuf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask/xmc"
)

// The xmc mask sends once in 50 ms, and queues up to 4 MB of a connection meanwhile. It makes each
// batch in five steps, every one in memory of its own, so one upload held 20 MB and four of them were
// more than the 50 MB that iOS gives a VPN. On a line of 100 Mbit/s a batch is 600 KB.
//
// boundedXMC holds a writer back before the queue: it starts with 256 KB and grows as long as batches
// leave faster than the next one comes and there is memory for it, see dynbuf. Where memory is short it
// stops at 640 KB, which is 100 Mbit/s for a connection.
type boundedXMC struct{ *xmc.Config }

func (c *XMC) BuildTcpmask() (internet.TCPMask, error) {
	config, err := c.Build()
	if err != nil {
		return nil, err
	}
	return boundedXMC{config.(*xmc.Config)}, nil
}

func (m boundedXMC) WrapConnClient(ctx context.Context, conn net.Conn, dest *xnet.Destination, dialer *internet.MaskDialer) (net.Conn, error) {
	queue := newXMCQueue()
	masked, err := m.Config.WrapConnClient(ctx, &xmcSocket{conn, queue}, dest, dialer)
	if err != nil {
		return nil, err
	}
	return &xmcConn{Conn: masked, queue: queue}, nil
}

func (m boundedXMC) WrapConnServer(ctx context.Context, conn net.Conn) (net.Conn, error) {
	queue := newXMCQueue()
	masked, err := m.Config.WrapConnServer(ctx, &xmcSocket{conn, queue})
	if err != nil {
		return nil, err
	}
	return &xmcConn{Conn: masked, queue: queue}, nil
}

const (
	xmcTick      = 50 * time.Millisecond
	xmcMostQueue = 4 << 20 // the mask's own
	xmcLowQueue  = 640 << 10
	xmcCopies    = 5
	xmcPiece     = 16 << 10
)

// xmcQueue counts what is written into the mask and not sent yet. The mask compresses nothing: what
// it sends is never less than what it was given.
type xmcQueue struct {
	size *dynbuf.Size

	access   sync.Mutex
	waiting  int
	batch    int           // what went out since the size was told last
	busy     time.Duration // how long that took on the socket
	deadline time.Time
	closed   bool
	changed  chan struct{} // closed when any of it changes; nil: nobody waits
}

func newXMCQueue() *xmcQueue {
	most := int32(xmcMostQueue)
	if common.LowMemory || h2window.Enabled {
		most = xmcLowQueue
	}
	return &xmcQueue{size: dynbuf.Shared.NewSize(most, xmcCopies, xmcTick/2)}
}

func (q *xmcQueue) tellLocked() {
	if q.changed != nil {
		close(q.changed)
		q.changed = nil
	}
}

// add waits until there is room for n bytes more.
func (q *xmcQueue) add(n int) error {
	for {
		q.access.Lock()
		if q.closed {
			q.access.Unlock()
			return net.ErrClosed
		}
		if q.waiting == 0 || q.waiting+n <= int(q.size.Limit()) {
			q.waiting += n
			q.access.Unlock()
			return nil
		}
		if q.changed == nil {
			q.changed = make(chan struct{})
		}
		changed, deadline := q.changed, q.deadline
		q.access.Unlock()
		if deadline.IsZero() {
			<-changed
			continue
		}
		timer := time.NewTimer(time.Until(deadline))
		select {
		case <-changed:
			timer.Stop()
		case <-timer.C:
			return os.ErrDeadlineExceeded
		}
	}
}

// sent takes n bytes on the wire off. The mask's own bytes are among them, so the last of a batch
// ends it at zero, not below.
func (q *xmcQueue) sent(n int, took time.Duration) {
	q.access.Lock()
	defer q.access.Unlock()
	n = min(n, q.waiting)
	q.waiting -= n
	q.batch += n
	q.busy += took
	if limit := int(q.size.Limit()); q.waiting == 0 || q.batch >= limit {
		if q.batch > 0 {
			q.size.Sent(int32(q.batch), q.batch+xmcPiece > limit, q.busy)
		}
		q.batch, q.busy = 0, 0
	}
	if n > 0 {
		q.tellLocked()
	}
}

func (q *xmcQueue) setDeadline(deadline time.Time) {
	q.access.Lock()
	defer q.access.Unlock()
	q.deadline = deadline
	q.tellLocked()
}

func (q *xmcQueue) close() {
	q.access.Lock()
	defer q.access.Unlock()
	q.closed = true
	q.tellLocked()
	q.size.Close()
}

// xmcSocket is the connection under the mask.
type xmcSocket struct {
	net.Conn
	queue *xmcQueue
}

func (s *xmcSocket) Write(b []byte) (int, error) {
	started := time.Now()
	n, err := s.Conn.Write(b)
	s.queue.sent(n, time.Since(started))
	if err != nil { // the mask sends nothing any more, and does not close the connection
		s.queue.close()
	}
	return n, err
}

// Close is also the mask's own, when the connection failed under it: nothing is sent any more.
func (s *xmcSocket) Close() error {
	s.queue.close()
	return s.Conn.Close()
}

// xmcConn is the connection the mask gives.
type xmcConn struct {
	net.Conn
	queue *xmcQueue
}

func (c *xmcConn) Write(b []byte) (written int, err error) {
	for len(b) > 0 {
		piece := b[:min(len(b), xmcPiece)]
		if err = c.queue.add(len(piece)); err != nil {
			return written, err
		}
		n, err := c.Conn.Write(piece)
		written += n
		if err != nil {
			return written, err
		}
		b = b[n:]
	}
	return written, nil
}

func (c *xmcConn) Close() error {
	c.queue.close()
	return c.Conn.Close()
}

func (c *xmcConn) SetDeadline(t time.Time) error {
	c.queue.setDeadline(t)
	return c.Conn.SetDeadline(t)
}

func (c *xmcConn) SetWriteDeadline(t time.Time) error {
	c.queue.setDeadline(t)
	return c.Conn.SetWriteDeadline(t)
}
