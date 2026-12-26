package transport

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	mDNS "github.com/miekg/dns"
)

// A UDP query was sent once. When its datagram, or the answer, was lost, the query failed after the
// whole timeout of 10 seconds, and asking again did not help: the DNS client lets the same question
// wait for the query under way. On a network that loses packets a page then hung for 10 seconds. An
// unanswered query is now sent again over the same connection after 1, 3 and 7 seconds; the first
// answer wins, and an error is the first sending's. From Leadaxe/sing-box-lx SPEC 177.
var (
	udpRetransmitInterval = time.Second // doubled for each
	udpRetransmitLimit    = 3
)

// udpExchange is a query with its retransmissions.
type udpExchange struct {
	multiplexer *queryMultiplexer
	ctx         context.Context // of all its sendings
	cancel      context.CancelFunc
	message     *mDNS.Msg
	callback    func(response *mDNS.Msg, err error)

	access   sync.Mutex
	finished bool
	timer    *time.Timer
	interval time.Duration
	left     int // retransmissions left
	resets   int // sendings that ended with their connection, see firstDone
}

func (m *queryMultiplexer) exchangeRetransmitAsync(ctx context.Context, message *mDNS.Msg, callback func(response *mDNS.Msg, err error)) {
	exchange := &udpExchange{multiplexer: m, message: message, callback: callback, interval: udpRetransmitInterval, left: udpRetransmitLimit}
	exchange.ctx, exchange.cancel = context.WithCancel(ctx)
	exchange.access.Lock()
	exchange.timer = time.AfterFunc(exchange.interval, exchange.retransmit)
	exchange.access.Unlock()
	m.ExchangeAsync(exchange.ctx, message, exchange.firstDone)
}

func (m *queryMultiplexer) exchangeRetransmit(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
	type result struct {
		response *mDNS.Msg
		err      error
	}
	done := make(chan result, 1)
	m.exchangeRetransmitAsync(ctx, message, func(response *mDNS.Msg, err error) {
		done <- result{response, err}
	})
	answer := <-done
	return answer.response, answer.err
}

// firstDone ends the query with the outcome of the first sending. One that ended because the
// connections were reset under it (a query with a larger EDNS0 size does that) goes again at once.
func (e *udpExchange) firstDone(response *mDNS.Msg, err error) {
	if errors.Is(err, net.ErrClosed) && e.ctx.Err() == nil {
		e.access.Lock()
		again := !e.finished && e.resets < udpRetransmitLimit
		e.resets++
		e.access.Unlock()
		if again {
			e.multiplexer.ExchangeAsync(e.ctx, e.message, e.firstDone)
			return
		}
	}
	e.finish(response, err)
}

func (e *udpExchange) retransmit() {
	e.access.Lock()
	if e.finished {
		e.access.Unlock()
		return
	}
	e.left--
	silent := e.left < udpRetransmitLimit-1 // the second and later: two sendings had no answer
	if e.left > 0 {
		e.interval *= 2
		e.timer = time.AfterFunc(e.interval, e.retransmit)
	}
	e.access.Unlock()
	if silent {
		e.multiplexer.leaveSilent(e.message)
	}
	e.multiplexer.ExchangeAsync(e.ctx, e.message, func(response *mDNS.Msg, err error) {
		if err == nil {
			e.finish(response, nil)
		}
	})
}

// leaveSilent has the next queries take a new connection, when the one that message went out on has
// received nothing at all since. Its flow may be cut (a NAT that forgot it, a proxy's QUIC connection
// that no longer answers), and every resend over it was lost too, until the query failed after 10
// seconds. Queries that wait on the old connection may still be answered there.
func (m *queryMultiplexer) leaveSilent(message *mDNS.Msg) {
	var silent []*multiplexConn
	m.queryAccess.Lock()
	for _, pending := range m.queries {
		if pending.message == message && pending.conn.readEpoch.Load() == pending.readEpoch {
			silent = append(silent, pending.conn)
		}
	}
	m.queryAccess.Unlock()
	for _, conn := range silent {
		m.connection.retire(conn)
	}
}

// retire takes conn out of use for new users; it is closed with its last one.
func (p *ConnPool[T]) retire(conn T) {
	p.access.Lock()
	shouldClose := !p.closed && p.retireShared(p.state, conn)
	p.access.Unlock()
	if shouldClose {
		p.options.Close(conn, net.ErrClosed)
	}
}

func (e *udpExchange) finish(response *mDNS.Msg, err error) {
	e.access.Lock()
	if e.finished {
		e.access.Unlock()
		return
	}
	e.finished = true
	e.timer.Stop()
	e.access.Unlock()
	e.cancel()
	e.callback(response, err)
}
