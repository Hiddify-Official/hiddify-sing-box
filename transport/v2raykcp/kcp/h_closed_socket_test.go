package kcp

import (
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// hSocket takes everything and answers nothing until it is closed.
type hSocket struct{ closed atomic.Bool }

func (s *hSocket) Write(p []byte) (int, error) {
	if s.closed.Load() {
		return 0, &net.OpError{Op: "write", Err: net.ErrClosed}
	}
	return len(p), nil
}

func (s *hSocket) Close() error {
	s.closed.Store(true)
	return nil
}

// A session whose socket is closed lets go of what it had still to send.
func TestH_ClosedSocketEndsTheSession(t *testing.T) {
	socket := &hSocket{}
	conn := NewConnection(ConnMetadata{}, socket, socket, &Config{
		Mtu: 1350, Tti: 10, UplinkCapacity: 50, DownlinkCapacity: 50, CwndMultiplier: 1, MaxSendingWindow: 2 << 20,
	})
	if _, err := conn.Write(make([]byte, 512<<10)); err != nil {
		t.Fatal(err)
	}
	socket.Close()
	time.Sleep(200 * time.Millisecond) // the next flushes find it closed
	ended := make(chan struct{})
	go func() {
		conn.SetState(StateTerminated)
		conn.Terminate()
		close(ended)
	}()
	select {
	case <-ended:
	case <-time.After(2 * time.Second):
		t.Fatal("it still holds its window")
	}
	if !conn.sendingWorker.IsEmpty() {
		t.Fatal("the window was not released")
	}
}
