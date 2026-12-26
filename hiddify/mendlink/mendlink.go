// Copyright (C) 2026 Hiddify. GPL-3.0-or-later.

// Package mendlink puts package mend under any proxy with one setting that both ends share. The packets of a proxy over
// UDP are mended as they are. The connections of one over TCP travel as streams of a QUIC connection, which is mended,
// to the same port: TCP itself can not be mended, as the system has slowed down for a loss before anything else sees
// it. QUIC sends with BBR, on systems too that let no app choose what TCP does, and needs no root.
//
// Where UDP does not get through, the connections go over TCP as without it.
package mendlink

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"sync"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-box/hiddify/mend"
	"github.com/sagernet/sing-box/hiddify/quicbbr"
	"github.com/sagernet/sing-box/hiddify/quicsilence"
	"github.com/sagernet/sing/common/baderror"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	packetChannel = 0
	streamChannel = 1
	protocol      = "mend"

	// a proxy's connection waits that long for UDP alone, and a line that does not carry it is left alone for a while
	headStart  = 600 * time.Millisecond
	forgetAway = 2 * time.Minute
)

var quicConfig = &quic.Config{
	HandshakeIdleTimeout:           5 * time.Second,
	MaxIdleTimeout:                 40 * time.Second,
	KeepAlivePeriod:                12 * time.Second,
	MaxIncomingStreams:             1 << 60,
	MaxIncomingUniStreams:          -1,
	InitialPacketSize:              mend.MaxPayload,
	DisablePathMTUDiscovery:        true,
	InitialStreamReceiveWindow:     512 << 10,
	MaxStreamReceiveWindow:         8 << 20,
	InitialConnectionReceiveWindow: 1 << 20,
	MaxConnectionReceiveWindow:     16 << 20,
}

// The ends know each other by the password: a packet not sealed with it never gets to QUIC. TLS is there because QUIC
// has none without, so its certificate is made up, and not checked.
var certificate = sync.OnceValues(func() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Unix(0, 0), NotAfter: time.Now().AddDate(30, 0, 0)}
	content, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	return tls.Certificate{Certificate: [][]byte{content}, PrivateKey: key}, err
})

// stream is a proxy's connection.
type stream struct {
	*quic.Stream
	conn *quic.Conn
}

func (s *stream) Read(p []byte) (int, error) {
	n, err := s.Stream.Read(p)
	return n, baderror.WrapQUIC(err)
}

func (s *stream) Write(p []byte) (int, error) {
	n, err := s.Stream.Write(p)
	return n, baderror.WrapQUIC(err)
}

func (s *stream) LocalAddr() net.Addr  { return s.conn.LocalAddr() }
func (s *stream) RemoteAddr() net.Addr { return s.conn.RemoteAddr() }
func (s *stream) CloseWrite() error    { return s.Stream.Close() }

func (s *stream) Close() error {
	s.CancelRead(0)
	return s.Stream.Close()
}

// hello is the first byte of a stream, so that the server sees it before the proxy says something.
const hello = 1

// Server is the server's end on one UDP socket.
type Server struct {
	conn     *mend.Conn
	quic     *quic.Transport
	listener *quic.Listener
	streams  chan net.Conn
	ctx      context.Context
	cancel   context.CancelFunc
}

func NewServer(conn net.PacketConn, password string) (*Server, error) {
	mended, err := mend.NewConn(conn, password, true, 0)
	if err != nil {
		return nil, err
	}
	made, err := certificate()
	if err != nil {
		return nil, err
	}
	transport := &quic.Transport{Conn: mended.Channel(streamChannel)}
	listener, err := transport.Listen(&tls.Config{Certificates: []tls.Certificate{made}, NextProtos: []string{protocol}, MinVersion: tls.VersionTLS13}, quicConfig)
	if err != nil {
		return nil, err
	}
	s := &Server{conn: mended, quic: transport, listener: listener, streams: make(chan net.Conn, 128)}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	go s.accept()
	return s, nil
}

// Packets are those of a proxy over UDP.
func (s *Server) Packets() net.PacketConn { return s.conn.Channel(packetChannel) }

func (s *Server) accept() {
	defer s.cancel()
	for {
		conn, err := s.listener.Accept(s.ctx)
		if err != nil {
			return
		}
		quicbbr.Use(conn)
		go func() {
			for {
				accepted, err := conn.AcceptStream(s.ctx)
				if err != nil {
					return
				}
				go func() {
					first := make([]byte, 1)
					_ = accepted.SetReadDeadline(time.Now().Add(10 * time.Second))
					if _, err := accepted.Read(first); err != nil || first[0] != hello {
						accepted.CancelRead(0)
						accepted.CancelWrite(0)
						return
					}
					_ = accepted.SetReadDeadline(time.Time{})
					select {
					case s.streams <- &stream{accepted, conn}:
					case <-s.ctx.Done():
						accepted.CancelRead(0)
						accepted.CancelWrite(0)
					}
				}()
			}
		}()
	}
}

func (s *Server) Close() error {
	s.cancel()
	return E.Errors(s.listener.Close(), s.quic.Close(), s.conn.Close())
}

// Listener is a TCP listener that also gives the streams of the server.
func (s *Server) Listener(listener net.Listener) net.Listener {
	merged := &mergedListener{Listener: listener, server: s, accepted: make(chan accepted), done: make(chan struct{})}
	go merged.loop()
	return merged
}

type accepted struct {
	conn net.Conn
	err  error
}

type mergedListener struct {
	net.Listener
	server   *Server
	accepted chan accepted
	done     chan struct{}
	once     sync.Once
}

func (l *mergedListener) loop() {
	for {
		conn, err := l.Listener.Accept()
		select {
		case l.accepted <- accepted{conn, err}:
		case <-l.done:
			if conn != nil {
				conn.Close()
			}
			return
		}
		if E.IsClosed(err) {
			return
		}
	}
}

func (l *mergedListener) Accept() (net.Conn, error) {
	select {
	case a := <-l.accepted:
		return a.conn, a.err
	case conn := <-l.server.streams:
		return conn, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *mergedListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return E.Errors(l.Listener.Close(), l.server.Close())
}

// Client is the client's end of the connections to one server.
type Client struct {
	password string
	// Packets opens a UDP socket to the server, and TCP a connection without mending.
	Packets func(ctx context.Context) (net.PacketConn, net.Addr, error)
	TCP     func(ctx context.Context) (net.Conn, error)

	access  sync.Mutex
	conn    *quic.Conn
	dialing chan struct{}
	err     error
	away    time.Time // UDP did not get through until then
}

func NewClient(password string) *Client { return &Client{password: password} }

func (c *Client) alive() *quic.Conn {
	if c.conn != nil && c.conn.Context().Err() == nil && !quicsilence.Leave(c.conn) {
		return c.conn
	}
	return nil
}

// connect gives the QUIC connection that all share, made when there is none.
func (c *Client) connect(ctx context.Context) (*quic.Conn, error) {
	c.access.Lock()
	if conn := c.alive(); conn != nil {
		c.access.Unlock()
		return conn, nil
	}
	dialing := c.dialing
	if dialing == nil {
		dialing = make(chan struct{})
		c.dialing = dialing
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), quicConfig.HandshakeIdleTimeout)
			defer cancel()
			conn, err := c.dial(ctx)
			c.access.Lock()
			defer c.access.Unlock()
			c.conn, c.err, c.dialing = conn, err, nil
			if err != nil {
				c.away = time.Now().Add(forgetAway)
			}
			close(dialing)
		}()
	}
	c.access.Unlock()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-dialing:
	}
	c.access.Lock()
	defer c.access.Unlock()
	if conn := c.alive(); conn != nil {
		return conn, nil
	}
	return nil, E.Cause(c.err, "mend")
}

func (c *Client) dial(ctx context.Context) (*quic.Conn, error) {
	packets, to, err := c.Packets(ctx)
	if err != nil {
		return nil, err
	}
	mended, err := mend.NewConn(packets, c.password, false, 0)
	if err != nil {
		packets.Close()
		return nil, err
	}
	transport := &quic.Transport{Conn: mended.Channel(streamChannel)}
	conn, err := transport.Dial(ctx, to, &tls.Config{InsecureSkipVerify: true, ServerName: protocol, NextProtos: []string{protocol}, MinVersion: tls.VersionTLS13}, quicConfig)
	if err != nil {
		transport.Close()
		mended.Close()
		return nil, err
	}
	quicbbr.Use(conn)
	context.AfterFunc(conn.Context(), func() {
		transport.Close()
		mended.Close()
	})
	return conn, nil
}

func (c *Client) stream(ctx context.Context) (net.Conn, error) {
	conn, err := c.connect(ctx)
	if err != nil {
		return nil, err
	}
	opened, err := conn.OpenStream()
	if err != nil {
		return nil, baderror.WrapQUIC(err)
	}
	if _, err = opened.Write([]byte{hello}); err != nil {
		return nil, baderror.WrapQUIC(err)
	}
	return &stream{opened, conn}, nil
}

// DialTCP opens a connection of a proxy: a stream, or a TCP connection where UDP does not get through.
func (c *Client) DialTCP(ctx context.Context) (net.Conn, error) {
	c.access.Lock()
	away := c.alive() == nil && time.Now().Before(c.away)
	c.access.Unlock()
	if away {
		return c.TCP(ctx)
	}
	type result struct {
		conn net.Conn
		err  error
	}
	results := make(chan result, 2)
	go func() {
		conn, err := c.stream(ctx)
		results <- result{conn, err}
	}()
	timer := time.NewTimer(headStart)
	defer timer.Stop()
	pending, overTCP := 1, false
	startTCP := func() {
		if !overTCP {
			overTCP = true
			pending++
			go func() {
				conn, err := c.TCP(ctx)
				results <- result{conn, err}
			}()
		}
	}
	var errors []error
	for {
		select {
		case <-timer.C:
			startTCP()
		case r := <-results:
			pending--
			if r.err == nil {
				go func(pending int) { // the other one comes too late
					for ; pending > 0; pending-- {
						if late := <-results; late.conn != nil {
							late.conn.Close()
						}
					}
				}(pending)
				return r.conn, nil
			}
			errors = append(errors, r.err)
			startTCP()
			if pending == 0 {
				return nil, E.Errors(errors...)
			}
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// Close ends the QUIC connection, with its streams.
func (c *Client) Close() error {
	c.access.Lock()
	defer c.access.Unlock()
	if c.conn != nil {
		return c.conn.CloseWithError(0, "")
	}
	return nil
}
