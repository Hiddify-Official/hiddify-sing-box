package masque

import (
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box/hiddify/tundevice"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// hLossyLine carries packets from one device to the other 10 ms later, but every fiftieth.
func hLossyLine(from, to *stackDevice) {
	type sent struct {
		packet []byte
		at     time.Time
	}
	line := make(chan sent, 100000)
	go func() {
		for next := range line {
			time.Sleep(time.Until(next.at.Add(10 * time.Millisecond)))
			_, _ = to.Write([][]byte{next.packet}, 0)
		}
	}()
	defer close(line)
	slab, packets := make([]byte, 4000), make([]tundevice.ReadPacket, 1)
	for count := 1; ; count++ {
		if _, err := from.Read(slab, packets); err != nil {
			return
		}
		if count%50 != 0 {
			packet := slab[packets[0].Offset : packets[0].Offset+packets[0].Size]
			line <- sent{append([]byte(nil), packet...), time.Now()}
		}
	}
}

// An upload over WARP is fast on a line that loses packets.
func TestH_LossyTunnelIsFast(t *testing.T) {
	open := func(address string) *stackDevice {
		device, err := newStackDevice(DeviceOptions{
			Context: context.Background(), Logger: logger.NOP(), MTU: DefaultMTU,
			Address: []netip.Prefix{netip.MustParsePrefix(address)},
		})
		require.NoError(t, err)
		t.Cleanup(func() { device.Close() })
		return device
	}
	near, far := open("172.16.0.2/32"), open("192.0.2.1/32")
	go hLossyLine(near, far)
	go hLossyLine(far, near)
	listener, err := far.stack.ListenTCP(netip.MustParseAddrPort("192.0.2.1:80"))
	require.NoError(t, err)
	got := make(chan int64, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		n, _ := io.Copy(io.Discard, conn)
		got <- n
	}()
	conn, err := near.DialContext(t.Context(), N.NetworkTCP, M.ParseSocksaddr("192.0.2.1:80"))
	require.NoError(t, err)
	const size = 6 << 20
	start := time.Now()
	go func() {
		conn.Write(make([]byte, size))
		conn.Close()
	}()
	select {
	case n := <-got:
		require.EqualValues(t, size, n)
		t.Logf("%.0f Mbit/s", size*8/time.Since(start).Seconds()/1e6)
	case <-time.After(6 * time.Second):
		t.Fatal("under 8 Mbit/s")
	}
}

// WARP drops packets of 1400 bytes, but the stack takes what comes in up to the MTU.
func TestH_StackMTU(t *testing.T) {
	for mtu, want := range map[uint32]uint32{1280: 1280, 1300: 1280, 1400: 1372} {
		require.Equal(t, want, stackMTU(mtu))
	}
	open := func(address string) *stackDevice {
		device, err := newStackDevice(DeviceOptions{
			Context: context.Background(), Logger: logger.NOP(), MTU: 1400,
			Address: []netip.Prefix{netip.MustParsePrefix(address)},
		})
		require.NoError(t, err)
		t.Cleanup(func() { device.Close() })
		return device
	}
	device := open("172.16.0.2/32")
	conn, err := device.ListenPacket(t.Context(), M.ParseSocksaddr("192.0.2.1:53"))
	require.NoError(t, err)
	packet := make([]byte, 1400)
	ip := header.IPv4(packet)
	ip.Encode(&header.IPv4Fields{
		TotalLength: 1400, TTL: 64, Protocol: uint8(header.UDPProtocolNumber),
		SrcAddr: netip.MustParseAddr("192.0.2.1"), DstAddr: netip.MustParseAddr("172.16.0.2"),
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	header.UDP(ip.Payload()).Encode(&header.UDPFields{SrcPort: 53, DstPort: uint16(conn.LocalAddr().(*net.UDPAddr).Port), Length: 1380})
	_, err = device.Write([][]byte{packet}, 0)
	require.NoError(t, err)
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(3*time.Second)))
	n, _, err := conn.ReadFrom(make([]byte, 2000))
	require.NoError(t, err)
	require.Equal(t, 1372, n)
}

// Where the tunnel is a TCP connection nothing is lost in it, and Cubic is faster.
func TestH_TunnelCongestion(t *testing.T) {
	tunnel := &Tunnel{}
	require.Equal(t, "bbr", tunnel.tcpCongestion())
	tunnel.conn = &connection{}
	require.Equal(t, "bbr", tunnel.tcpCongestion())
	tunnel.conn = &connection{http2: true}
	require.Equal(t, "cubic", tunnel.tcpCongestion())
}
