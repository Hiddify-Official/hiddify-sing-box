package xhttp

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"slices"
	"sync"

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
	access  sync.Mutex
	waiting []chan error // the uploads without an answer, the oldest first
	err     error        // why it takes no more
}

func hNewUploadConn(conn net.Conn) *hUploadConn {
	c := &hUploadConn{Conn: conn}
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
		var answer chan error
		if len(c.waiting) > 0 {
			answer = c.waiting[0]
			c.waiting = c.waiting[1:]
		}
		c.access.Unlock()
		if answer == nil { // such as "408 Request Timeout" before the server closes
			c.fail(E.New("unexpected answer: ", response.Status))
			return
		}
		if response.StatusCode != http.StatusOK {
			answer <- E.New("bad status code: ", response.Status)
		} else {
			answer <- nil
		}
		if err != nil || response.Close {
			c.fail(E.New("the server closed the connection"))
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
	for _, answer := range waiting {
		answer <- hLostUpload{err}
	}
}

func (c *hUploadConn) failed() bool {
	c.access.Lock()
	defer c.access.Unlock()
	return c.err != nil
}

// post writes one upload. Its answer comes over the channel.
func (c *hUploadConn) post(request []byte) (<-chan error, error) {
	answer := make(chan error, 1)
	c.access.Lock()
	if c.err != nil {
		c.access.Unlock()
		return nil, c.err
	}
	c.waiting = append(c.waiting, answer)
	c.access.Unlock()
	if _, err := c.Conn.Write(request); err != nil {
		c.fail(err)
		return nil, err
	}
	return answer, nil
}

// hLostUpload is the error of an upload whose connection ended before the answer.
type hLostUpload struct{ error }

func (e hLostUpload) Unwrap() error { return e.error }

// hUploadConns are the connections nobody writes to. The one used last is taken first.
type hUploadConns struct {
	access sync.Mutex
	conns  []*hUploadConn
}

func (p *hUploadConns) take() *hUploadConn {
	p.access.Lock()
	defer p.access.Unlock()
	for len(p.conns) > 0 {
		last := len(p.conns) - 1
		conn := p.conns[last]
		p.conns[last] = nil
		p.conns = p.conns[:last]
		if !conn.failed() {
			return conn
		}
	}
	return nil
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
		conn := c.hTakeWarm(ctx) // the connection dialled ahead, if there is one
		if conn == nil {
			conn = c.hUploads.take()
		}
		isNew := conn == nil
		if isNew {
			newConn, err := c.dialUploadConn(context.WithoutCancel(ctx))
			if err != nil {
				return err
			}
			conn = hNewUploadConn(newConn)
		}
		hGotConn(ctx)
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
