package mendlink

import (
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/hiddify/quicsilence"

	"github.com/stretchr/testify/require"
)

type hCut struct {
	net.PacketConn
	cut *atomic.Bool
}

func (c hCut) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.cut.Load() {
		return len(p), nil
	}
	return c.PacketConn.WriteTo(p, addr)
}

// When the UDP flow is cut, the next connections get another one after quicsilence.Timeout, not after
// QUIC's 40 seconds.
func TestH_LeavesACutFlow(t *testing.T) {
	timeout := quicsilence.Timeout
	defer func() { quicsilence.Timeout = timeout }()
	quicsilence.Timeout = time.Second
	tcp, udp, _ := hServe(t, 0, "secret")
	client := hClient(t, tcp, udp, 0, "secret")
	cut := new(atomic.Bool) // of the next flow
	open := client.Packets
	client.Packets = func(ctx context.Context) (net.PacketConn, net.Addr, error) {
		conn, addr, err := open(ctx)
		return hCut{conn, cut}, addr, err
	}
	conn, err := client.DialTCP(context.Background())
	require.NoError(t, err)
	require.IsType(t, &stream{}, conn)
	hEcho(t, conn)

	cut.Store(true)
	cut = new(atomic.Bool)
	started := time.Now()
	require.Eventually(t, func() bool {
		conn, err := client.DialTCP(context.Background())
		if err != nil {
			return false
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(300 * time.Millisecond))
		conn.Write([]byte("ping"))
		_, err = io.ReadFull(conn, make([]byte, 4))
		return err == nil
	}, 10*time.Second, 10*time.Millisecond)
	require.Greater(t, time.Since(started), quicsilence.Timeout/2, "the flow was not cut")
}
