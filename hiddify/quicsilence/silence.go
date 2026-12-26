// Package quicsilence moves new streams away from a QUIC connection that died without a word: a filter
// drops its packets from some moment on, a NAT forgot it, or the server restarted. QUIC itself says so
// after its idle timeout, 30 seconds, and until then every new connection through the proxy hung.
//
// The peer acknowledges packets within milliseconds, so one that has not for Timeout is gone, or the
// line is. The streams on the old connection stay: if it was only the line, they go on.
package quicsilence

import (
	"context"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/sagernet/quic-go"
)

// Timeout is how long a peer may leave a connection without any answer. A variable for tests; it is
// also that of the HTTP/3 clients (http3.SilenceTimeout).
var Timeout = 5 * time.Second

// Leave reports whether new streams should not go over conn, which is then retired: it lasts as long
// as the streams on it.
func Leave(conn *quic.Conn) bool {
	if conn.SilentFor() < Timeout {
		return false
	}
	conn.Retire()
	return true
}

// Client is a client of sing-quic (Hysteria, Hysteria2, TUIC), which keeps its connection to itself.
type Client interface {
	CloseWithError(err error) error
	SetKeepIdleConnections(keep bool)
	CloseIdleConnections()
}

// Clients is one client, and another one in its place when the connection of the first is silent.
type Clients[C Client] struct {
	ctx     context.Context
	create  func(ctx context.Context) (C, error)
	access  sync.Mutex
	current watched[C]
	retired []watched[C]
	noIdle  bool
}

type watched[C Client] struct {
	client C
	watch  *quic.SilenceWatch
}

// New makes the first client. create has to give it its context, which its connections are dialed with.
func New[C Client](ctx context.Context, create func(ctx context.Context) (C, error)) (*Clients[C], error) {
	clients := &Clients[C]{ctx: ctx, create: create}
	first, err := clients.newClient()
	if err != nil {
		return nil, err
	}
	clients.current = first
	return clients, nil
}

func (c *Clients[C]) newClient() (watched[C], error) {
	watch := new(quic.SilenceWatch)
	client, err := c.create(quic.WithSilenceWatch(c.ctx, watch))
	return watched[C]{client, watch}, err
}

// Get returns the client for a new stream or UDP session.
func (c *Clients[C]) Get() C {
	c.access.Lock()
	defer c.access.Unlock()
	if c.current.watch.SilentFor() < Timeout {
		return c.current.client
	}
	next, err := c.newClient()
	if err != nil { // the same options were good before
		return c.current.client
	}
	if c.noIdle {
		next.client.SetKeepIdleConnections(false)
	}
	old := c.current
	c.current = next
	old.watch.Retire()
	old.client.SetKeepIdleConnections(false) // closes when nothing runs on it
	c.retired = append(slices.DeleteFunc(c.retired, func(it watched[C]) bool { return it.watch.Ended() }), old)
	return next.client
}

// CloseWithError closes all connections. The client can be used again, as those of sing-quic.
func (c *Clients[C]) CloseWithError(err error) error {
	c.access.Lock()
	defer c.access.Unlock()
	for _, it := range c.retired {
		it.client.CloseWithError(os.ErrClosed)
	}
	c.retired = nil
	return c.current.client.CloseWithError(err)
}

func (c *Clients[C]) SetKeepIdleConnections(keep bool) {
	c.access.Lock()
	defer c.access.Unlock()
	c.noIdle = !keep
	c.current.client.SetKeepIdleConnections(keep)
}

func (c *Clients[C]) CloseIdleConnections() {
	c.access.Lock()
	defer c.access.Unlock()
	c.current.client.CloseIdleConnections()
}

// Poll is Leave for a QUIC library that does not tell for how long the peer is silent, only how many
// packets came. The caller holds a lock, and opens a stream after each Leave that is false.
type Poll struct {
	asked   time.Time
	packets uint64
}

func (p *Poll) Leave(packets uint64) bool {
	if p.asked.IsZero() || packets != p.packets {
		p.asked, p.packets = time.Now(), packets
		return false
	}
	return time.Since(p.asked) >= Timeout
}
