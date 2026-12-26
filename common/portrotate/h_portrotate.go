// Package portrotate is a UDP socket that moves to a new local port every few packets.
//
// Some networks judge DNS traffic by its flow, the addresses and ports of both sides: on an Iranian
// line every flow to port 53 of an outside resolver goes silent after 15 to 27 queries, whatever
// they ask, while a query from a new port is answered at once. An ordinary resolver never notices, it
// asks each question from a port of its own. A DNS tunnel that keeps one socket for each resolver
// stands still after its first second. So the DNS tunnels send through one of these.
package portrotate

import (
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/sagernet/sing/common"
	M "github.com/sagernet/sing/common/metadata"
)

const (
	// DefaultPackets is how many packets go to one address from one port. The lowest limit seen is 15.
	DefaultPackets = 10
	// linger is how long a port left behind waits for the answers still to come, and silence how long
	// one may go without any before it is left early: its flow, or its NAT mapping, is gone.
	linger  = 3 * time.Second
	silence = 2 * time.Second
	// maxIdle is how long a port may rest and still be used: NATs forget a UDP mapping in 30 seconds.
	maxIdle = 15 * time.Second
	// maxLeft bounds the ports left behind that wait for answers.
	maxLeft          = 128
	maxLeftLowMemory = 32
	// maxDatagram is more than any DNS answer over UDP.
	maxDatagram = 4096
)

// PacketConn is a net.PacketConn over a sequence of sockets. A socket that fails is replaced at the
// next write, so reads never fail before Close.
type PacketConn struct {
	open    func() (net.PacketConn, error)
	packets int

	mu      sync.Mutex
	current *socket
	left    []*socket // left behind, the oldest first
	addr    net.Addr  // of the last socket
	closed  bool

	received  chan datagram
	done      chan struct{}
	deadline  chan struct{} // closed when the read deadline passes; replaced when it is set
	closeOnce sync.Once
}

type datagram struct {
	data []byte
	addr net.Addr
}

type socket struct {
	net.PacketConn
	sent     map[netip.AddrPort]int
	waiting  int       // packets sent less packets received
	lastSend time.Time // zero before the first
	since    time.Time // when the wait for an answer began: the oldest send since the last answer
	left     bool
}

// New returns a PacketConn that sends at most packets to one address from one port, DefaultPackets
// for 0, and never moves by itself for less. open makes each socket; the first one is made here.
func New(packets int, open func() (net.PacketConn, error)) (*PacketConn, error) {
	if packets == 0 {
		packets = DefaultPackets
	}
	c := &PacketConn{open: open, packets: packets, received: make(chan datagram, 64), done: make(chan struct{}), deadline: make(chan struct{})}
	c.mu.Lock()
	defer c.mu.Unlock()
	_, err := c.nextLocked()
	if err != nil {
		return nil, err
	}
	return c, nil
}

// nextLocked leaves the current socket and opens the next.
func (c *PacketConn) nextLocked() (*socket, error) {
	conn, err := c.open()
	if err != nil {
		return nil, err
	}
	if old := c.current; old != nil {
		c.leaveLocked(old)
	}
	s := &socket{PacketConn: conn, sent: make(map[netip.AddrPort]int, 1)}
	c.current, c.addr = s, conn.LocalAddr()
	go c.readLoop(s)
	return s, nil
}

func (c *PacketConn) leaveLocked(s *socket) {
	s.left = true
	c.current = nil
	if s.waiting <= 0 {
		_ = s.Close()
		return
	}
	_ = s.SetReadDeadline(time.Now().Add(linger)) // ends its readLoop
	c.left = append(c.left, s)
	limit := maxLeft
	if common.LowMemory {
		limit = maxLeftLowMemory
	}
	for len(c.left) > limit {
		_ = c.left[0].Close()
		c.left = c.left[1:]
	}
}

// spent reports whether s should not send to destination any more.
func (c *PacketConn) spent(s *socket, destination netip.AddrPort, now time.Time) bool {
	if c.packets < 0 || s.lastSend.IsZero() {
		return false
	}
	return s.sent[destination] >= c.packets || now.Sub(s.lastSend) > maxIdle || s.waiting > 0 && now.Sub(s.since) > silence
}

func (c *PacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	destination := M.SocksaddrFromNet(addr).AddrPort()
	now := time.Now()
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return 0, net.ErrClosed
	}
	s := c.current
	if s == nil || c.spent(s, destination, now) {
		next, err := c.nextLocked()
		if err != nil && s == nil {
			c.mu.Unlock()
			return 0, err
		}
		if err == nil {
			s = next
		}
	}
	s.sent[destination]++
	if s.waiting <= 0 {
		s.waiting, s.since = 0, now
	}
	s.waiting++
	s.lastSend = now
	c.mu.Unlock()
	n, err := s.WriteTo(p, addr)
	if err != nil {
		c.drop(s)
	}
	return n, err
}

// drop leaves a socket that failed, for the next write to open another one.
func (c *PacketConn) drop(s *socket) {
	_ = s.Close()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.current == s {
		c.current = nil
		return
	}
	for i, left := range c.left {
		if left == s {
			c.left = append(c.left[:i:i], c.left[i+1:]...)
			return
		}
	}
}

var buffers = sync.Pool{New: func() any { return new([maxDatagram]byte) }}

func (c *PacketConn) readLoop(s *socket) {
	buffer := buffers.Get().(*[maxDatagram]byte)
	defer buffers.Put(buffer)
	defer c.drop(s)
	for {
		n, addr, err := s.ReadFrom(buffer[:])
		if err != nil {
			return
		}
		c.mu.Lock()
		s.waiting--
		s.since = time.Now()
		finished := s.left && s.waiting <= 0
		c.mu.Unlock()
		select {
		case c.received <- datagram{append([]byte(nil), buffer[:n]...), addr}:
		case <-c.done:
			return
		}
		if finished {
			return
		}
	}
}

func (c *PacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select { // closed is closed, whatever else is ready
	case <-c.done:
		return 0, nil, net.ErrClosed
	default:
	}
	c.mu.Lock()
	deadline := c.deadline
	c.mu.Unlock()
	select {
	case d := <-c.received:
		return copy(p, d.data), d.addr, nil
	case <-deadline:
		return 0, nil, os.ErrDeadlineExceeded
	case <-c.done:
		return 0, nil, net.ErrClosed
	}
}

func (c *PacketConn) Close() error {
	c.closeOnce.Do(func() {
		close(c.done)
		c.mu.Lock()
		sockets := c.left
		if c.current != nil {
			sockets = append(sockets, c.current)
		}
		c.closed, c.current, c.left = true, nil, nil
		c.mu.Unlock()
		for _, s := range sockets {
			_ = s.Close()
		}
	})
	return nil
}

func (c *PacketConn) LocalAddr() net.Addr {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.addr
}

func (c *PacketConn) SetDeadline(t time.Time) error { return c.SetReadDeadline(t) }

func (c *PacketConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	passed := make(chan struct{})
	c.deadline = passed
	if t.IsZero() {
		return nil
	}
	if wait := time.Until(t); wait > 0 {
		time.AfterFunc(wait, func() { close(passed) })
	} else {
		close(passed)
	}
	return nil
}

// SetWriteDeadline does nothing: a UDP write does not wait for the peer.
func (c *PacketConn) SetWriteDeadline(time.Time) error { return nil }

// conn is a PacketConn to one address, as a connected socket.
type conn struct {
	*PacketConn
	remote net.Addr
}

// NewConn is New for sockets connected to one address, which dial makes.
func NewConn(packets int, dial func() (net.Conn, error)) (net.Conn, error) {
	var remote net.Addr
	c, err := New(packets, func() (net.PacketConn, error) {
		connected, err := dial()
		if err != nil {
			return nil, err
		}
		if remote == nil { // the first one, made by New
			remote = connected.RemoteAddr()
		}
		return connectedSocket{connected}, nil
	})
	if err != nil {
		return nil, err
	}
	return &conn{c, remote}, nil
}

func (c *conn) Read(p []byte) (int, error) {
	n, _, err := c.ReadFrom(p)
	return n, err
}

func (c *conn) Write(p []byte) (int, error) { return c.WriteTo(p, c.remote) }

func (c *conn) RemoteAddr() net.Addr { return c.remote }

// connectedSocket is a connected socket as a net.PacketConn.
type connectedSocket struct{ net.Conn }

func (s connectedSocket) ReadFrom(p []byte) (int, net.Addr, error) {
	n, err := s.Read(p)
	return n, s.RemoteAddr(), err
}

func (s connectedSocket) WriteTo(p []byte, _ net.Addr) (int, error) { return s.Write(p) }
