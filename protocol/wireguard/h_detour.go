package wireguard

import (
	"context"
	"net"
	"sync"
	"time"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/hiddify/sendqueue"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// detourDialer makes the UDP connections of the WireGuard link through a detour.
//
// The link dials for the first packet it sends, and waits for the dial with its lock held, which a close
// and a suspend take as well. It writes from the goroutine that sends all of a peer's packets. A detour
// that does not answer a dial, or its cancel, or that carries UDP in a stream that stalled, would hold
// them for as long as that lasts. So:
//
//   - A dial runs on a goroutine of its own and is given up when its context ends, when the endpoint moves
//     to another address or closes, and after the TCP timeout. One that ends later is thrown away.
//   - A dial that failed is not tried again for a second: every packet would try.
//   - A connection that is not a UDP socket is written through a queue (package sendqueue).
//
// It also reports a connection that is made again (the detour's selection changed, or the connection was
// recovered): the path to the peer may be another one then.
type detourDialer struct {
	N.Dialer
	onReconnect func()

	access    sync.Mutex
	cancel    context.CancelFunc // of the dial on its way
	connected [2]bool            // over IPv4 and IPv6, which have a connection each
	closed    bool
	failure   error
	failedAt  time.Time
}

const detourRetryInterval = time.Second

func newDetourDialer(dialer N.Dialer, onReconnect func()) *detourDialer {
	return &detourDialer{Dialer: dialer, onReconnect: onReconnect}
}

func familyOf(destination M.Socksaddr) int {
	if destination.IsIPv6() {
		return 1
	}
	return 0
}

func (d *detourDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	d.access.Lock()
	if d.closed {
		d.access.Unlock()
		return nil, net.ErrClosed
	}
	if d.failure != nil && time.Since(d.failedAt) < detourRetryInterval {
		defer d.access.Unlock()
		return nil, d.failure
	}
	// the connection may live on the context it was dialed with: it ends with the connection
	connCtx, cancel := context.WithCancel(ctx)
	d.cancel = cancel
	d.access.Unlock()

	type result struct {
		conn net.PacketConn
		err  error
	}
	dialed := make(chan result)
	go func() {
		conn, err := d.Dialer.ListenPacket(connCtx, destination)
		select {
		case dialed <- result{conn, err}:
		case <-connCtx.Done():
			if err == nil {
				conn.Close()
			}
		}
	}()
	timer := time.NewTimer(C.TCPTimeout)
	defer timer.Stop()
	var made result
	select {
	case made = <-dialed:
	case <-connCtx.Done():
		made.err = net.ErrClosed
	case <-timer.C:
		made.err = E.New("dial through the detour timed out")
	}

	d.access.Lock()
	d.cancel = nil
	if made.err == nil && d.closed {
		made.err = net.ErrClosed
	}
	d.failure, d.failedAt = nil, time.Now()
	if made.err != nil {
		if connCtx.Err() == nil { // not given up: the detour failed
			d.failure = made.err
		}
		d.access.Unlock()
		cancel()
		common.Close(made.conn)
		return nil, made.err
	}
	reconnected := d.connected[familyOf(destination)]
	d.connected[familyOf(destination)] = true
	d.access.Unlock()
	if reconnected {
		go d.onReconnect()
	}
	return &detourConn{PacketConn: sendqueue.Wrap(bufio.NewPacketConn(made.conn)), cancel: cancel}, nil
}

// abort gives up the dial on its way, and lets the next one go at once.
func (d *detourDialer) abort() {
	d.access.Lock()
	defer d.access.Unlock()
	if d.cancel != nil {
		d.cancel()
	}
	d.failure = nil
}

// close is abort for good.
func (d *detourDialer) close() {
	d.access.Lock()
	d.closed = true
	d.access.Unlock()
	d.abort()
}

// reconnects reports whether the next connection to destination counts as made again.
func (d *detourDialer) reconnects(destination M.Socksaddr) bool {
	d.access.Lock()
	defer d.access.Unlock()
	return d.connected[familyOf(destination)]
}

type detourConn struct {
	net.PacketConn
	cancel context.CancelFunc
}

func (c *detourConn) Close() error {
	err := c.PacketConn.Close()
	c.cancel()
	return err
}

func (c *detourConn) Upstream() any {
	return c.PacketConn
}
