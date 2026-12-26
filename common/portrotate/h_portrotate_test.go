package portrotate

import (
	"net"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// filter is a resolver behind a filter that lets limit packets of each flow through.
func filter(t *testing.T, limit int) (address string, flows func() int) {
	t.Helper()
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { server.Close() })
	var mu sync.Mutex
	seen := make(map[string]int)
	go func() {
		buffer := make([]byte, 1500)
		for {
			n, addr, err := server.ReadFrom(buffer)
			if err != nil {
				return
			}
			mu.Lock()
			seen[addr.String()]++
			through := seen[addr.String()] <= limit
			mu.Unlock()
			if through {
				_, _ = server.WriteTo(buffer[:n], addr)
			}
		}
	}()
	return server.LocalAddr().String(), func() int {
		mu.Lock()
		defer mu.Unlock()
		return len(seen)
	}
}

func ask(t *testing.T, conn net.Conn, tries int) (answered int) {
	t.Helper()
	for i := range tries {
		_, err := conn.Write([]byte{byte(i)})
		require.NoError(t, err)
		require.NoError(t, conn.SetReadDeadline(time.Now().Add(50*time.Millisecond)))
		buffer := make([]byte, 16)
		if n, err := conn.Read(buffer); err == nil && n == 1 && buffer[0] == byte(i) {
			answered++
		}
	}
	return
}

// A filter that lets only a few packets of a flow through stops one socket, and not this one.
func TestH_PortRotatePastAFlowLimit(t *testing.T) {
	t.Parallel()
	address, _ := filter(t, 15)
	plain, err := net.Dial("udp", address)
	require.NoError(t, err)
	defer plain.Close()
	require.Equal(t, 15, ask(t, plain, 20))

	conn, err := NewConn(0, func() (net.Conn, error) { return net.Dial("udp", address) })
	require.NoError(t, err)
	defer conn.Close()
	require.Equal(t, 100, ask(t, conn, 100))
	require.Equal(t, address, conn.RemoteAddr().String())
}

// The limit counts for each address: a socket that sends to many in turns is kept as long.
func TestH_PortRotateCountsForEachAddress(t *testing.T) {
	t.Parallel()
	first, firstFlows := filter(t, 1000)
	second, secondFlows := filter(t, 1000)
	conn, err := New(5, func() (net.PacketConn, error) { return net.ListenPacket("udp", "127.0.0.1:0") })
	require.NoError(t, err)
	defer conn.Close()
	for range 10 {
		for _, address := range []string{first, second} {
			to, _ := net.ResolveUDPAddr("udp", address)
			_, err := conn.WriteTo([]byte("x"), to)
			require.NoError(t, err)
			_, from, err := conn.ReadFrom(make([]byte, 16))
			require.NoError(t, err)
			require.Equal(t, address, from.String())
		}
	}
	require.Equal(t, 2, firstFlows())
	require.Equal(t, 2, secondFlows())
}

// A port left behind still brings the answers that were on their way, and is closed once they came.
// A socket closed from outside, as sing-box does when the network changes, is replaced.
func TestH_PortRotateKeepsLateAnswers(t *testing.T) {
	t.Parallel()
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer server.Close()
	var sockets []net.PacketConn
	conn, err := New(1, func() (net.PacketConn, error) {
		socket, err := net.ListenPacket("udp", "127.0.0.1:0")
		sockets = append(sockets, socket)
		return socket, err
	})
	require.NoError(t, err)
	defer conn.Close()
	var from []net.Addr
	buffer := make([]byte, 16)
	for range 3 {
		_, err = conn.WriteTo([]byte("x"), server.LocalAddr())
		require.NoError(t, err)
		_, addr, err := server.ReadFrom(buffer)
		require.NoError(t, err)
		from = append(from, addr)
	}
	require.Len(t, sockets, 3)
	for _, addr := range from {
		_, err = server.WriteTo([]byte("late"), addr)
		require.NoError(t, err)
		n, _, err := conn.ReadFrom(buffer)
		require.NoError(t, err)
		require.Equal(t, "late", string(buffer[:n]))
	}
	require.Eventually(t, func() bool { return sockets[0].SetReadDeadline(time.Time{}) != nil }, time.Second, 5*time.Millisecond, "a finished port stays open")

	require.NoError(t, sockets[2].Close())
	require.Eventually(t, func() bool {
		_, err := conn.WriteTo([]byte("y"), server.LocalAddr())
		return err == nil && len(sockets) == 4
	}, time.Second, 5*time.Millisecond)

	require.NoError(t, conn.Close())
	_, _, err = conn.ReadFrom(buffer)
	require.ErrorIs(t, err, net.ErrClosed)
	_, err = conn.WriteTo([]byte("z"), server.LocalAddr())
	require.ErrorIs(t, err, net.ErrClosed)
}
