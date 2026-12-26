package xhttp

import (
	"bufio"
	"context"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptrace"
	"slices"
	"sync"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

// The connections packet-up sends its uploads on over HTTP/1.1.
//
// A connection takes the next upload as soon as the one before is written, without waiting for its
// answer. Nobody read the answers, in Xray's client neither, and that lost uploads in three ways:
//
//   - A server or a CDN closes a connection that is idle for a minute or so. The next upload was
//     written into it all the same, as TCP takes one write after the other side has closed, and the
//     proxied connection waited for its answer for good. After a restart of the server each
//     connection in the pool did this to one proxied connection.
//   - Unread, the answers filled the buffers of a connection in a long upload, until the server could
//     not write any more, and read no more uploads.
//   - An upload the server refused ended nothing.
//
// Now each connection has a reader. PostPacket returns when its upload is answered, as over HTTP/2.

// hUploadConn is one connection. Whoever took it from the pool writes to it alone.
type hUploadConn struct {
	net.Conn
	pool    *hUploadConns
	access  sync.Mutex
	waiting []hSentUpload // the uploads without an answer, the oldest first
	asked   int64         // when the oldest of them became the oldest, see hSilenceNow
	heard   int64         // when the last answer came, or the connection was made
	retired bool          // no more uploads go into it: it closes when those under way are answered
	err     error         // why it takes no more
}

type hSentUpload struct {
	answer chan error
	size   int // what it has of the pool's window
}

func hNewUploadConn(conn net.Conn, pool *hUploadConns) *hUploadConn {
	c := &hUploadConn{Conn: conn, pool: pool, heard: hSilenceNow()}
	go c.readAnswers()
	return c
}

func (c *hUploadConn) readAnswers() {
	reader := bufio.NewReader(c.Conn)
	for {
		response, err := http.ReadResponse(reader, nil)
		if err != nil {
			c.fail(E.Cause(err, "read the answer to an upload"))
			return
		}
		_, err = io.Copy(io.Discard, response.Body)
		response.Body.Close()
		c.access.Lock()
		c.heard = hSilenceNow()
		c.asked = c.heard
		var sent hSentUpload
		if len(c.waiting) > 0 {
			sent = c.waiting[0]
			c.waiting = c.waiting[1:]
		}
		last := c.retired && len(c.waiting) == 0
		c.access.Unlock()
		if sent.answer == nil { // such as "408 Request Timeout" before the server closes
			c.fail(E.New("unexpected answer: ", response.Status))
			return
		}
		c.pool.release(sent.size)
		if response.StatusCode != http.StatusOK {
			sent.answer <- E.New("bad status code: ", response.Status)
		} else {
			sent.answer <- nil
		}
		if err != nil || response.Close || last {
			c.fail(E.New("the connection was closed"))
			return
		}
	}
}

// fail closes the connection. The uploads in it get a hLostUpload.
func (c *hUploadConn) fail(err error) {
	c.access.Lock()
	if c.err != nil {
		c.access.Unlock()
		return
	}
	c.err = err
	waiting := c.waiting
	c.waiting = nil
	c.access.Unlock()
	c.Conn.Close()
	for _, sent := range waiting { // none when retire calls: that has the pool locked
		c.pool.release(sent.size)
		sent.answer <- hLostUpload{err}
	}
}

func (c *hUploadConn) failed() bool {
	c.access.Lock()
	defer c.access.Unlock()
	return c.err != nil
}

// unanswered is how much is under way.
func (c *hUploadConn) unanswered() (size int) {
	c.access.Lock()
	defer c.access.Unlock()
	for _, sent := range c.waiting {
		size += sent.size
	}
	return size
}

// post writes one upload, which has its place in the window. Its answer comes over the channel.
func (c *hUploadConn) post(request []byte) (<-chan error, error) {
	answer := make(chan error, 1)
	c.access.Lock()
	if c.err != nil {
		c.access.Unlock()
		c.pool.release(len(request))
		return nil, c.err
	}
	if len(c.waiting) == 0 {
		c.asked = hSilenceNow()
	}
	c.waiting = append(c.waiting, hSentUpload{answer, len(request)})
	c.access.Unlock()
	if _, err := c.Conn.Write(request); err != nil {
		c.fail(err)
		return nil, err
	}
	return answer, nil
}

// silentSince is when it got the upload that it did not answer in time, 0 when it is fine, and
// heard when something last came.
func (c *hUploadConn) silentSince() (since int64, heard int64) {
	c.access.Lock()
	defer c.access.Unlock()
	if len(c.waiting) > 0 && hSilenceNow()-c.asked >= int64(hSilenceTimeout) {
		return c.asked, c.heard
	}
	return 0, c.heard
}

// retire closes the connection as soon as nothing is under way. What is loses its place in the
// window, which has size bytes more then.
func (c *hUploadConn) retire() (size int) {
	c.access.Lock()
	c.retired = true
	idle := len(c.waiting) == 0
	for i := range c.waiting {
		size += c.waiting[i].size
		c.waiting[i].size = 0
	}
	c.access.Unlock()
	if idle {
		c.fail(E.New("the server does not answer"))
	}
	return size
}

// hLostUpload is the error of an upload whose connection ended before the answer.
type hLostUpload struct{ error }

func (e hLostUpload) Unwrap() error { return e.error }

// Over HTTP/2 the server's window holds the uploads back. Here nothing did but the buffers of the
// system, 4 MB and more for each connection: on a slow line a big upload put many seconds of data
// into one connection, and the uploads of all other proxied connections waited behind it.
const (
	// hUploadWindow is the most that may be under way: 80 Mbit/s with a round trip of 200 ms.
	hUploadWindow = 2 << 20
	// With more than hUploadQueue under way in every connection another one is dialled, up to
	// hUploadMaxConns of them.
	hUploadQueue    = 64 << 10
	hUploadMaxConns = 8
)

// hUploadConns are the connections nobody writes to.
type hUploadConns struct {
	access sync.Mutex
	conns  []*hUploadConn
	since  int64         // connections that nothing came from since then are taken for dead
	used   int           // of hUploadWindow
	freed  chan struct{} // closed when some of it is free again; nil: nobody waits
}

// reserve waits for a place in the window.
func (p *hUploadConns) reserve(size int) {
	for {
		p.access.Lock()
		p.takeOutSilent()
		if p.used == 0 || p.used+size <= hUploadWindow {
			p.used += size
			p.access.Unlock()
			return
		}
		if p.freed == nil {
			p.freed = make(chan struct{})
		}
		freed := p.freed
		p.access.Unlock()
		timer := time.NewTimer(time.Second) // to look for silent connections
		select {
		case <-freed:
		case <-timer.C:
		}
		timer.Stop()
	}
}

func (p *hUploadConns) release(size int) {
	p.access.Lock()
	defer p.access.Unlock()
	p.releaseLocked(size)
}

func (p *hUploadConns) releaseLocked(size int) {
	if size == 0 {
		return
	}
	p.used -= size
	if p.freed != nil {
		close(p.freed)
		p.freed = nil
	}
}

// isAlive is for a connection that was not in the pool.
func (p *hUploadConns) isAlive(conn *hUploadConn) bool {
	p.access.Lock()
	defer p.access.Unlock()
	p.takeOutSilent()
	_, heard := conn.silentSince()
	return heard >= p.since && !conn.failed()
}

// take returns the connection with the least under way, of several the one used last, or nil when
// another one should be dialled.
func (p *hUploadConns) take() *hUploadConn {
	p.access.Lock()
	defer p.access.Unlock()
	p.takeOutSilent()
	p.conns = slices.DeleteFunc(p.conns, (*hUploadConn).failed)
	best, least := -1, math.MaxInt
	for i := len(p.conns) - 1; i >= 0 && least > 0; i-- {
		if unanswered := p.conns[i].unanswered(); unanswered < least {
			best, least = i, unanswered
		}
	}
	if best < 0 || least > hUploadQueue && len(p.conns) < hUploadMaxConns {
		return nil
	}
	conn := p.conns[best]
	p.conns = slices.Delete(p.conns, best, best+1)
	return conn
}

// silentSince is the latest of the connections, and heard the earliest.
func (p *hUploadConns) silentSince() (since int64, heard int64) {
	p.access.Lock()
	defer p.access.Unlock()
	return p.silentSinceLocked()
}

func (p *hUploadConns) silentSinceLocked() (since int64, heard int64) {
	heard = math.MaxInt64
	for _, conn := range p.conns {
		connSince, connHeard := conn.silentSince()
		since, heard = max(since, connSince), min(heard, connHeard)
	}
	return since, heard
}

// takeOutSilent takes out the connections that do not answer any more, and those that nothing came
// from since: see hTakeOutSilent.
func (p *hUploadConns) takeOutSilent() {
	since, _ := p.silentSinceLocked()
	if since == 0 {
		return
	}
	p.since = since
	p.conns = slices.DeleteFunc(p.conns, func(conn *hUploadConn) bool {
		_, heard := conn.silentSince()
		if heard < since {
			p.releaseLocked(conn.retire())
		}
		return heard < since
	})
}

func (p *hUploadConns) put(conn *hUploadConn) {
	if conn.failed() {
		return
	}
	p.access.Lock()
	defer p.access.Unlock()
	p.conns = append(slices.DeleteFunc(p.conns, (*hUploadConn).failed), conn)
}

// hPostHTTP1 sends one upload, written out in full, and waits for its answer.
//
// When a connection that was used before ends without an answer, the upload is sent again on another
// one: the server throws away what it has already, by the sequence number.
func (c *DefaultDialerClient) hPostHTTP1(ctx context.Context, request []byte) error {
	trace := httptrace.ContextClientTrace(ctx)
	for {
		hGotConn(ctx)
		c.hUploads.reserve(len(request)) // post or its answer gives it back
		conn := c.hTakeWarm(ctx)         // the connection dialled ahead, if there is one
		if conn != nil && !c.hUploads.isAlive(conn) {
			conn.retire()
			conn = nil
		}
		if conn == nil {
			conn = c.hUploads.take()
		}
		isNew := conn == nil
		if isNew {
			newConn, err := c.dialUploadConn(context.WithoutCancel(ctx))
			if err != nil {
				c.hUploads.release(len(request))
				return err
			}
			conn = hNewUploadConn(newConn, &c.hUploads)
			hGotConn(ctx) // the dial says nothing about how fast the network takes the upload
		}
		answer, err := conn.post(request)
		if err == nil {
			c.hUploads.put(conn)
			if trace != nil && trace.WroteRequest != nil {
				trace.WroteRequest(httptrace.WroteRequestInfo{})
			}
			err = <-answer
			if _, isLost := err.(hLostUpload); !isLost {
				return err
			}
		}
		if isNew || c.hClosed.Load() {
			return err
		}
	}
}
