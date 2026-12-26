package finalmask

import (
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// A mask that takes everything at once and sends it later, as xmc does.
type hQueueingMask struct {
	net.Conn
	queue chan []byte
}

func (m *hQueueingMask) Write(b []byte) (int, error) {
	m.queue <- append([]byte(nil), b...)
	return len(b), nil
}

func TestH_XMCQueueHoldsWritersBack(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	queue := newXMCQueue()
	socket := &xmcSocket{client, queue}
	mask := &hQueueingMask{Conn: socket, queue: make(chan []byte, 10000)}
	conn := &xmcConn{Conn: mask, queue: queue}

	require.NoError(t, conn.SetWriteDeadline(time.Now().Add(100*time.Millisecond)))
	n, err := conn.Write(make([]byte, 2<<20)) // nothing is sent: only the queue takes it
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	require.LessOrEqual(t, n, 256<<10)
	require.GreaterOrEqual(t, n, 64<<10)
	require.NoError(t, conn.SetWriteDeadline(time.Time{}))

	go io.Copy(io.Discard, server)
	go func() {
		for b := range mask.queue {
			socket.Write(append(b, 0, 0, 0)) // with bytes of the mask's own
		}
	}()
	for range 50 {
		n, err = conn.Write(make([]byte, 1<<20))
		require.NoError(t, err)
		require.Equal(t, 1<<20, n)
	}

	// A writer that waits ends with the connection.
	server.Close()
	require.Eventually(t, func() bool { _, err := conn.Write(make([]byte, 1<<20)); return err != nil }, time.Second, time.Millisecond)
	require.NoError(t, conn.Close())
	close(mask.queue)
}
