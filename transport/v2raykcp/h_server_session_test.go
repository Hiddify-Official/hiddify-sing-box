//go:build with_kcp

package v2raykcp

import (
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// hStuckSocket does not get rid of what goes to one of the clients.
type hStuckSocket struct {
	net.PacketConn
	access sync.Mutex
	stuck  string
	until  chan struct{}
}

func (s *hStuckSocket) WriteTo(p []byte, to net.Addr) (int, error) {
	s.access.Lock()
	stuck := s.stuck == to.String()
	s.access.Unlock()
	if stuck {
		<-s.until
	}
	return s.PacketConn.WriteTo(p, to)
}

// A session that is busy sending holds up nobody else: one loop reads the socket for all of them.
func TestH_BusySessionHoldsUpNobody(t *testing.T) {
	server, err := NewServer(context.Background(), log.NewNOPFactory().Logger(), option.V2RayKCPOptions{}, nil, hEchoHandler{})
	require.NoError(t, err)
	listener, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	socket := &hStuckSocket{PacketConn: listener, until: make(chan struct{})}
	require.NoError(t, server.ServePacket(socket))
	defer server.Close()
	defer close(socket.until)

	client, err := NewClient(context.Background(), N.SystemDialer, M.SocksaddrFromNet(listener.LocalAddr()), option.V2RayKCPOptions{}, nil)
	require.NoError(t, err)
	echo := func(conn net.Conn) {
		conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		_, err := conn.Write([]byte("ping"))
		require.NoError(t, err)
		_, err = io.ReadFull(conn, make([]byte, 4))
		require.NoError(t, err)
	}
	busy, err := client.DialContext(context.Background())
	require.NoError(t, err)
	echo(busy)
	socket.access.Lock()
	socket.stuck = busy.LocalAddr().String()
	socket.access.Unlock()
	_, err = busy.Write(make([]byte, 20000))
	require.NoError(t, err)
	time.Sleep(300 * time.Millisecond)

	other, err := client.DialContext(context.Background())
	require.NoError(t, err)
	echo(other)
}
