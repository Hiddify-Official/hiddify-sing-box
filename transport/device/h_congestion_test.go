package device

import (
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// hSink is the far end of the tunnel: it counts what it gets.
type hSink struct {
	tun.Handler
	got chan int64
}

func (h *hSink) JudgeFlow(uint8, netip.AddrPort, netip.AddrPort, []byte) tun.FlowVerdict {
	return tun.FlowVerdict{}
}

func (h *hSink) NewConnectionEx(_ context.Context, conn net.Conn, _ M.Socksaddr, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	n, _ := io.Copy(io.Discard, conn)
	conn.Close()
	h.got <- n
}

// hLossyLine carries packets to the other device 10 ms later, but every fiftieth.
func hLossyLine(t *testing.T, to Device) PacketWriter {
	type sent struct {
		packet *buf.Buffer
		at     time.Time
	}
	line := make(chan sent, 100000)
	go func() {
		for {
			select {
			case next := <-line:
				time.Sleep(time.Until(next.at.Add(10 * time.Millisecond)))
				_ = to.WriteInboundBuffers([]*buf.Buffer{next.packet})
			case <-t.Context().Done():
				return
			}
		}
	}()
	var count int
	packets := make(chan []*buf.Buffer)
	go func() {
		for {
			select {
			case batch := <-packets:
				for _, packet := range batch {
					if count++; count%50 == 0 {
						packet.Release()
						continue
					}
					line <- sent{packet, time.Now()}
				}
			case <-t.Context().Done():
				return
			}
		}
	}()
	return func(batch []*buf.Buffer) error {
		select {
		case packets <- append([]*buf.Buffer(nil), batch...):
		case <-t.Context().Done():
			buf.ReleaseMulti(batch)
		}
		return nil
	}
}

// TCP in a tunnel that loses packets sends with BBR. With Cubic, WireGuard, AmneziaWG, IKEv2, OpenVPN and MASQUE
// got a few Mbit/s where 2 % are lost, each connection a fraction of one.
func TestH_LossyTunnelIsFast(t *testing.T) {
	sink := &hSink{got: make(chan int64, 1)}
	open := func(address string, handler tun.Handler) Device {
		device, err := New(Options{
			Context: t.Context(), Logger: logger.NOP(), Handler: handler, UDPTimeout: time.Minute, MTU: 1400,
			Configuration: Configuration{MTU: 1400, Address: []netip.Prefix{netip.MustParsePrefix(address)}},
		})
		require.NoError(t, err)
		t.Cleanup(func() { device.(io.Closer).Close() })
		return device
	}
	near, far := open("10.0.0.1/24", nil), open("10.0.0.2/24", sink)
	near.SetPacketWriter(hLossyLine(t, far))
	far.SetPacketWriter(hLossyLine(t, near))
	require.NoError(t, near.Start())
	require.NoError(t, far.Start())

	conn, err := near.DialContext(t.Context(), N.NetworkTCP, M.ParseSocksaddr("10.0.0.2:80"))
	require.NoError(t, err)
	const size = 6 << 20
	start := time.Now()
	go func() {
		conn.Write(make([]byte, size))
		conn.Close()
	}()
	select {
	case got := <-sink.got:
		require.EqualValues(t, size, got)
		t.Logf("%.0f Mbit/s", size*8/time.Since(start).Seconds()/1e6)
	case <-time.After(6 * time.Second):
		t.Fatal("under 8 Mbit/s")
	}
}
