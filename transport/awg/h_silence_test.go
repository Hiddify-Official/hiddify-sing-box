package awg

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

// hCutRelay passes packets on until cut, and after that only those from ports it did not see before.
type hCutRelay struct {
	access sync.Mutex
	flows  map[netip.AddrPort]*net.UDPConn // nil: cut
}

func (r *hCutRelay) start(t *testing.T, serverPort uint16) uint16 {
	r.flows = make(map[netip.AddrPort]*net.UDPConn)
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })
	go func() {
		buffer := make([]byte, 65535)
		for {
			n, source, err := listener.ReadFromUDPAddrPort(buffer)
			if err != nil {
				return
			}
			r.access.Lock()
			conn, known := r.flows[source]
			if !known {
				conn, err = net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(serverPort)})
				if err != nil {
					r.access.Unlock()
					return
				}
				r.flows[source] = conn
				t.Cleanup(func() { conn.Close() })
				go func() {
					reply := make([]byte, 65535)
					for {
						n, err := conn.Read(reply)
						if err != nil {
							return
						}
						r.access.Lock()
						alive := r.flows[source] != nil
						r.access.Unlock()
						if alive {
							listener.WriteToUDPAddrPort(reply[:n], source)
						}
					}
				}()
			}
			r.access.Unlock()
			if conn != nil {
				conn.Write(buffer[:n])
			}
		}
	}()
	return uint16(listener.LocalAddr().(*net.UDPAddr).Port)
}

func (r *hCutRelay) cut() {
	r.access.Lock()
	defer r.access.Unlock()
	for source := range r.flows {
		r.flows[source] = nil
	}
}

// A tunnel whose flow is cut goes on from another port. It repeated its handshake on the dead flow for
// good.
func TestH_SilentPeerIsReachedFromAnotherPort(t *testing.T) {
	wait, repeat := silentFor, silentRepeat
	t.Cleanup(func() { silentFor, silentRepeat = wait, repeat }) // after the devices are closed
	silentFor, silentRepeat = time.Second, 2*time.Second
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	relay := new(hCutRelay)
	_, client, serverAddress := hStartTunnelPairWithRelay(t, ctx, hObfuscation, func(serverPort uint16) uint16 { return relay.start(t, serverPort) })
	destination := M.SocksaddrFrom(serverAddress.Addr(), 8080)
	for range 3 {
		require.NoError(t, hEcho(t, ctx, client, destination))
	}
	dialer := client.bind.(*bind_adapter).dialer.(*hLoopbackDialer)
	conns := func() int {
		dialer.access.Lock()
		defer dialer.access.Unlock()
		return len(dialer.conns)
	}
	before := conns()
	relay.cut()
	require.Eventually(t, func() bool {
		tryCtx, cancelTry := context.WithTimeout(ctx, time.Second)
		defer cancelTry()
		return hEcho(t, tryCtx, client, destination) == nil
	}, 15*time.Second, 10*time.Millisecond)
	require.Greater(t, conns(), before)
}

func TestH_SilenceLeast(t *testing.T) {
	require.Equal(t, 64, silenceLeast("private_key=00\nlisten_port=1"))
	require.Equal(t, 81, silenceLeast("private_key=00\ns3=5\ns4=17\nh1=1"))
}
