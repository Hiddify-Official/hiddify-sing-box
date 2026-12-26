package mend

import (
	"bytes"
	"encoding/binary"
	"math/rand/v2"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// hLossy loses packets on their way out.
type hLossy struct {
	net.PacketConn
	access sync.Mutex
	random *rand.Rand
	loss   float64
	burst  int
	left   int
	sent   int
}

func (l *hLossy) WriteTo(p []byte, to net.Addr) (int, error) {
	l.access.Lock()
	l.sent++
	lost := l.left > 0
	if lost {
		l.left--
	} else if l.random.Float64() < l.loss/float64(max(l.burst, 1)) {
		lost, l.left = true, max(l.burst, 1)-1
	}
	l.access.Unlock()
	if lost {
		return len(p), nil
	}
	return l.PacketConn.WriteTo(p, to)
}

func hPair(t testing.TB, loss float64, burst int) (client, server *Conn, wire *hLossy) {
	listen := func() net.PacketConn {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		require.NoError(t, err)
		return conn
	}
	wire = &hLossy{PacketConn: listen(), random: rand.New(rand.NewPCG(1, 2)), loss: loss, burst: burst}
	client, err := NewConn(wire, "secret", false, 0)
	require.NoError(t, err)
	server, err = NewConn(&hLossy{PacketConn: listen(), random: rand.New(rand.NewPCG(3, 4)), loss: loss, burst: burst}, "secret", true, 0)
	require.NoError(t, err)
	t.Cleanup(func() { client.Close(); server.Close() })
	return
}

func TestH_Solver(t *testing.T) {
	random := rand.New(rand.NewPCG(5, 6))
	for range 300 {
		count := 1 + random.IntN(windowMax)
		missing := 1 + random.IntN(min(count, 20))
		first := uint32(1<<32 - 60) // the numbers wrap
		all := make([]*symbol, count)
		for i := range all {
			payload := make([]byte, 1+random.IntN(maxInner))
			for j := range payload {
				payload[j] = byte(random.Uint32())
			}
			all[i] = newSymbol()
			all[i].set(payload)
		}
		unknown := random.Perm(count)[:missing]
		s := solver{equations: map[uint32]*equation{}}
		told := map[uint32][]byte{}
		for repair := range missing + 2 {
			seed := uint16(random.Uint32())
			e := &equation{sum: newSymbol()}
			e.sum.size = 0
			for i, packet := range all {
				e.sum.add(coefficient(seed, first+uint32(i)), packet)
			}
			for i, packet := range all {
				if _, known := told[first+uint32(i)]; known || !hContains(unknown, i) {
					e.sum.add(coefficient(seed, first+uint32(i)), packet)
				} else {
					e.numbers, e.factors = append(e.numbers, first+uint32(i)), append(e.factors, coefficient(seed, first+uint32(i)))
				}
			}
			s.insert(e)
			if repair == 0 && missing > 1 { // one of them comes late
				i := unknown[0]
				told[first+uint32(i)] = bytes.Clone(all[i].payload())
				s.known(first+uint32(i), all[i])
			}
			for _, e := range s.solve() {
				told[e.numbers[0]] = bytes.Clone(e.sum.payload())
				s.known(e.numbers[0], e.sum)
			}
		}
		require.Len(t, told, missing)
		for number, payload := range told {
			require.Equal(t, all[number-first].payload(), payload)
		}
		require.Empty(t, s.equations)
	}
}

func hContains(list []int, i int) bool {
	for _, n := range list {
		if n == i {
			return true
		}
	}
	return false
}

func TestH_MendsLoss(t *testing.T) {
	for _, test := range []struct {
		name  string
		loss  float64
		burst int
		most  float64 // lost for good
		cost  float64 // packets on the wire for each
	}{{"none", 0, 1, 0, 1.06}, {"1 %", .01, 1, .001, 1.12}, {"5 %", .05, 1, .003, 1.25}, {"20 %", .2, 1, .01, 1.75}, {"bursts", .03, 6, .03, 1.45}} {
		t.Run(test.name, func(t *testing.T) {
			client, server, wire := hPair(t, test.loss, test.burst)
			const count = 30000
			done := make(chan struct{})
			var got, wrong, disorder int
			go func() {
				defer close(done)
				p := make([]byte, 2000)
				last := -1
				for got < count {
					server.SetReadDeadline(time.Now().Add(time.Second))
					n, from, err := server.ReadFrom(p)
					if err != nil {
						return
					}
					i := int(binary.BigEndian.Uint32(p))
					if n != 4+i%1200 || !bytes.Equal(p[4:n], bytes.Repeat([]byte{byte(i)}, n-4)) {
						wrong++
					}
					if i < last {
						disorder++
					}
					last = max(last, i)
					got++
					if i%8 == 0 { // the other way has traffic too
						server.WriteTo(p[:n], from)
					}
				}
			}()
			go func() {
				p := make([]byte, 2000)
				for {
					if _, _, err := client.ReadFrom(p); err != nil {
						return
					}
				}
			}()
			to := server.LocalAddr()
			for i := range count {
				p := append(binary.BigEndian.AppendUint32(nil, uint32(i)), bytes.Repeat([]byte{byte(i)}, i%1200)...)
				_, err := client.WriteTo(p, to)
				require.NoError(t, err)
				if i%20 == 0 {
					time.Sleep(time.Millisecond)
				}
			}
			<-done
			lost := float64(count-got) / count
			wire.access.Lock()
			cost := float64(wire.sent) / count
			wire.access.Unlock()
			t.Logf("lost %.2f %%, out of order %d, %.2f packets for each", lost*100, disorder, cost)
			require.Zero(t, wrong)
			require.LessOrEqual(t, lost, test.most)
			require.LessOrEqual(t, cost, test.cost)
		})
	}
}

func TestH_StrangersGetNoAnswer(t *testing.T) {
	_, server, _ := hPair(t, 0, 1)
	stranger, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer stranger.Close()
	go server.ReadFrom(make([]byte, 2000))
	for size := range 200 {
		stranger.WriteTo(make([]byte, size), server.LocalAddr())
	}
	other, err := NewConn(stranger, "another", false, 0)
	require.NoError(t, err)
	_, err = other.WriteTo([]byte("hello"), server.LocalAddr())
	require.NoError(t, err)
	stranger.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	_, _, err = stranger.ReadFrom(make([]byte, 2000))
	require.Error(t, err)
}

func BenchmarkSend(b *testing.B) {
	for _, loss := range []float64{0, .05, .2} {
		b.Run("loss "+time.Duration(loss*100).String(), func(b *testing.B) {
			client, server, _ := hPair(b, 0, 1)
			s := client.sending(server.LocalAddr())
			s.loss = loss
			s.setRate()
			client.PacketConn = hNowhere{client.PacketConn}
			payload := make([]byte, 1350)
			b.SetBytes(1350)
			b.ReportAllocs()
			for b.Loop() {
				s.send(0, payload)
			}
		})
	}
}

type hNowhere struct{ net.PacketConn }

func (hNowhere) WriteTo(p []byte, _ net.Addr) (int, error) { return len(p), nil }
