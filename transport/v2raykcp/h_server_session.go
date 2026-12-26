//go:build with_kcp

package v2raykcp

import "github.com/sagernet/sing-box/transport/v2raykcp/kcp"

// sessionInput is how many packets wait for a session: 340 KB of them.
const sessionInput = 256

// serverSession is a session of the server with a queue of its own for what comes in.
//
// One loop reads the socket for all sessions, and it used to hand each packet over itself. That waits while the
// session sends its window, up to 1500 packets. With a few sessions doing that on a busy server the loop fell
// behind, and the socket dropped acknowledgements and the clients' goodbyes, so the sessions sent their windows
// again and again to clients that were gone, for 45 seconds, and nobody got in.
type serverSession struct {
	*kcp.Connection
	input  chan []kcp.Segment
	closed chan struct{}
}

func newServerSession(conn *kcp.Connection) *serverSession {
	session := &serverSession{conn, make(chan []kcp.Segment, sessionInput), make(chan struct{})}
	go session.loop()
	return session
}

// push never waits. What finds the queue full is lost, as it would be in the socket, but only for this session.
func (s *serverSession) push(segments []kcp.Segment) {
	select {
	case s.input <- segments:
	default:
		for _, segment := range segments {
			segment.Release()
		}
	}
}

func (s *serverSession) loop() {
	for {
		select {
		case segments := <-s.input:
			s.Input(segments)
		case <-s.closed:
			return
		}
	}
}
