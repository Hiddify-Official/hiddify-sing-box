package portroam

import (
	"context"
	"hash/fnv"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// site is WARP behind the filter: machines that know the session only when it was made with them, and flows that end
// after cut bytes, both ways together. It is the dialer and the packet connection to it.
type site struct {
	N.Dialer
	machines uint32
	cut      int

	access   sync.Mutex
	used     map[netip.AddrPort]int
	session  uint32
	answers  chan packet
	arrived  int
	lastFlow netip.AddrPort
	closed   chan struct{}
	once     sync.Once
}

func (s *site) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) { return s, nil }

func (s *site) machine(server netip.AddrPort) uint32 {
	h := fnv.New32a()
	h.Write([]byte(server.String()))
	return (h.Sum32() >> 7) % s.machines
}

func (s *site) WriteTo(p []byte, to net.Addr) (int, error) {
	server := to.(*net.UDPAddr).AddrPort()
	s.access.Lock()
	defer s.access.Unlock()
	if s.used[server] += len(p); s.used[server] > s.cut {
		return len(p), nil
	}
	if p[0] == 1 {
		s.session = s.machine(server)
	} else if s.machine(server) != s.session {
		return len(p), nil
	}
	s.arrived++
	s.lastFlow = server
	if s.used[server] += len(p); s.used[server] <= s.cut { // each packet is answered with as much
		select {
		case s.answers <- packet{append([]byte(nil), p...), net.UDPAddrFromAddrPort(server)}:
		default:
		}
	}
	return len(p), nil
}

func (s *site) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case answer := <-s.answers:
		return copy(p, answer.data), answer.from, nil
	case <-s.closed:
		return 0, nil, net.ErrClosed
	}
}

func (s *site) Close() error                     { s.once.Do(func() { close(s.closed) }); return nil }
func (s *site) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (s *site) SetDeadline(time.Time) error      { return nil }
func (s *site) SetReadDeadline(time.Time) error  { return nil }
func (s *site) SetWriteDeadline(time.Time) error { return nil }

// A session carries many times what the filter allows one flow, and the tunnel sees one server all the time.
func TestH_SessionOutlastsItsFlows(t *testing.T) {
	line := &site{machines: 15, cut: 44 << 10, used: make(map[netip.AddrPort]int), answers: make(chan packet, 1000), closed: make(chan struct{})}
	server := netip.MustParseAddrPort("162.159.192.1:2408")
	roamer := new(Roamer)
	tunnel, err := roamer.Dialer(line).ListenPacket(t.Context(), M.SocksaddrFromNetIP(server))
	require.NoError(t, err)
	defer tunnel.Close()
	to := net.UDPAddrFromAddrPort(server)
	roamer.SetProbe(func() error {
		_, err := tunnel.WriteTo(append([]byte{4}, make([]byte, probeWire-1)...), to)
		return err
	})
	initiation := append([]byte{1}, make([]byte, initiationLen-1)...)
	_, err = tunnel.WriteTo(initiation, to)
	require.NoError(t, err)
	received := 0
	go func() {
		data := append([]byte{4}, make([]byte, 999)...)
		for t.Context().Err() == nil {
			if _, err := tunnel.WriteTo(data, to); err != nil {
				return
			}
			time.Sleep(time.Millisecond)
		}
	}()
	buffer := make([]byte, 2000)
	deadline := time.Now().Add(20 * time.Second)
	for received < 2<<20 {
		require.True(t, time.Now().Before(deadline), "only %d bytes came, over %d flows", received, roamer.Moves())
		n, from, err := tunnel.ReadFrom(buffer)
		require.NoError(t, err)
		require.Equal(t, server.String(), from.String())
		received += n
	}
	probes, answered := roamer.Stats()
	require.Greater(t, roamer.Moves(), int64(20))
	require.Less(t, answered, probes/5)
	require.NoError(t, tunnel.Close())
	_, _, err = tunnel.ReadFrom(buffer)
	for err == nil { // what had arrived
		_, _, err = tunnel.ReadFrom(buffer)
	}
	require.ErrorIs(t, err, net.ErrClosed)
}

// A question is as long as conn expects, and valid DNS with padding.
func TestH_Question(t *testing.T) {
	q := question(7)
	require.Len(t, q, ProbeSize-28)
	require.Equal(t, []byte{0, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1}, q[:12])
}
