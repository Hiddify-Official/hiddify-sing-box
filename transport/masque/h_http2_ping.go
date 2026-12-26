package masque

import (
	"context"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/hiddify/quicsilence"
	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/net/http2"
)

// A TCP connection that was cut without a word (a filter drops its packets, a NAT forgot it) gives an
// error only after many retransmissions: a tunnel over HTTP/2 stood still for 26 seconds and more. The
// stall watch (h_stall.go) notices, but it asks public resolvers through the tunnel, which a user's own
// server may not reach. This one asks the server itself, with an HTTP/2 PING.
//
// It starts to look when packets go out and none come in, so an idle tunnel has no timer and sends
// nothing. A ping without an answer ends the connection, and the tunnel connects again.
type http2Ping struct {
	client atomic.Pointer[http2.ClientConn]
	dead   func() // set before use: ends the connection

	start        time.Time
	waitingSince atomic.Int64 // when the first packet went out after the last that came in, 0: none waits
	armed        atomic.Bool  // a look is due
}

// http2PingKey is the context key a leg's http2Ping goes to its HTTP/2 client under.
type http2PingKey struct{}

// quiet is how long nothing comes in before a ping, and how long that has.
func (p *http2Ping) quiet() time.Duration { return quicsilence.Timeout / 2 }

func (p *http2Ping) sent() {
	if p == nil || p.dead == nil || p.waitingSince.Load() != 0 {
		return
	}
	p.waitingSince.Store(max(int64(time.Since(p.start)), 1))
	if p.armed.CompareAndSwap(false, true) {
		time.AfterFunc(p.quiet(), p.look)
	}
}

func (p *http2Ping) received() {
	if p != nil {
		p.waitingSince.Store(0)
	}
}

func (p *http2Ping) look() {
	since := p.waitingSince.Load()
	if since == 0 {
		p.armed.Store(false)
		return
	}
	if left := p.quiet() - (time.Since(p.start) - time.Duration(since)); left > 0 {
		time.AfterFunc(left, p.look)
		return
	}
	client := p.client.Load()
	if client == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), p.quiet())
	defer cancel()
	if client.Ping(ctx) != nil {
		p.dead()
		return
	}
	// the server is there, and only what the packets went to does not answer
	p.waitingSince.Store(0)
	p.armed.Store(false)
}

func (c *connection) sent() {
	c.stall.sent()
	c.ping.sent()
}

// received notes a packet that came in, and reports whether the tunnel has no use for it.
func (c *connection) received(packet []byte) bool {
	c.ping.received()
	return c.stall.received(packet)
}

// watchHTTP2 has the pings end conn, just adopted, where no stall watch does.
func (e *Tunnel) watchHTTP2(conn *connection) {
	if conn.ping == nil || conn.stall != nil {
		return
	}
	conn.ping.dead = func() {
		if e.drop(conn) {
			e.logger.WarnContext(e.ctx, E.New("MASQUE tunnel to ", conn.endpoint, " does not answer any more, connecting again"))
		}
	}
}

// http2Request makes the one request of a tunnel on a connection of its own.
type http2Request struct {
	http2.Transport
	dial func(ctx context.Context) (net.Conn, error)
}

func (r *http2Request) RoundTrip(request *http.Request) (*http.Response, error) {
	conn, err := r.dial(request.Context())
	if err != nil {
		return nil, err
	}
	client, err := r.NewClientConn(conn)
	if err != nil {
		conn.Close()
		return nil, err
	}
	if ping, _ := request.Context().Value(http2PingKey{}).(*http2Ping); ping != nil {
		ping.client.Store(client)
	}
	response, err := client.RoundTrip(request)
	if err != nil {
		client.Close()
	}
	return response, err
}
