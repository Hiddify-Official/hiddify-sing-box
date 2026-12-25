package mend

import (
	"encoding/binary"
	"slices"
	"sync"

	"github.com/klauspost/reedsolomon"
)

// windowMax is the most packets a repair covers. A longer window mends longer bursts, and costs that much more work.
const windowMax = 128

var (
	gf       reedsolomon.LowLevel // GF(256), with SIMD
	inverses [256]byte
)

func mul(a, b byte) byte {
	var product byte
	for ; b != 0; b >>= 1 {
		if b&1 != 0 {
			product ^= a
		}
		if a&0x80 != 0 {
			a = a<<1 ^ 0x1d // the polynomial of reedsolomon, 0x11d
		} else {
			a <<= 1
		}
	}
	return product
}

func init() {
	for a := 1; a < 256; a++ {
		for b := 1; b < 256; b++ {
			if mul(byte(a), byte(b)) == 1 {
				inverses[a] = byte(b)
				break
			}
		}
	}
}

// coefficient is that of packet number in the repair of seed, never 0.
func coefficient(seed uint16, number uint32) byte {
	x := uint64(number)<<16 | uint64(seed)
	x = (x ^ x>>30) * 0xbf58476d1ce4e5b9
	x = (x ^ x>>27) * 0x94d049bb133111eb
	return byte((x>>32)%255) + 1
}

const symbolSize = lengthSize + MaxPayload

// symbol is a packet with its length ahead, or a combination of some.
type symbol struct {
	data [symbolSize]byte
	size int // what may be other than 0
}

var symbols = sync.Pool{New: func() any { return new(symbol) }}

func newSymbol() *symbol { return symbols.Get().(*symbol) }

func (s *symbol) free() { symbols.Put(s) }

func (s *symbol) set(payload []byte) {
	binary.BigEndian.PutUint16(s.data[:], uint16(len(payload)))
	s.size = lengthSize + copy(s.data[lengthSize:], payload)
}

func (s *symbol) payload() []byte {
	n := int(binary.BigEndian.Uint16(s.data[:]))
	if n > MaxPayload || lengthSize+n > s.size {
		return nil
	}
	return s.data[lengthSize : lengthSize+n]
}

// grow has at least size bytes defined.
func (s *symbol) grow(size int) {
	if size > s.size {
		clear(s.data[s.size:size])
		s.size = size
	}
}

// add adds factor × other.
func (s *symbol) add(factor byte, other *symbol) {
	s.grow(other.size)
	gf.GalMulSliceXor(factor, other.data[:other.size], s.data[:other.size])
}

func (s *symbol) scale(factor byte) { gf.GalMulSlice(factor, s.data[:s.size], s.data[:s.size]) }

// equation is a repair without the packets that are known: a combination of the unknown ones, in order of number. The
// factor of the first is 1.
type equation struct {
	numbers []uint32
	factors []byte
	sum     *symbol
}

func before(a, b uint32) bool { return int32(a-b) < 0 }

func (e *equation) find(number uint32) int {
	low, high := 0, len(e.numbers)
	for low < high {
		if middle := (low + high) / 2; before(e.numbers[middle], number) {
			low = middle + 1
		} else {
			high = middle
		}
	}
	if low < len(e.numbers) && e.numbers[low] == number {
		return low
	}
	return -1
}

// known takes a packet that is known now out of the equation.
func (e *equation) known(number uint32, packet *symbol) {
	if i := e.find(number); i >= 0 {
		e.sum.add(e.factors[i], packet)
		e.numbers, e.factors = append(e.numbers[:i], e.numbers[i+1:]...), append(e.factors[:i], e.factors[i+1:]...)
	}
}

func (e *equation) normalize() {
	if len(e.factors) > 0 && e.factors[0] != 1 {
		inverse := inverses[e.factors[0]]
		for i := range e.factors {
			e.factors[i] = mul(e.factors[i], inverse)
		}
		e.sum.scale(inverse)
	}
}

// subtract takes factor × other out of e.
func (e *equation) subtract(factor byte, other *equation) {
	numbers, factors := make([]uint32, 0, len(e.numbers)+len(other.numbers)), make([]byte, 0, len(e.numbers)+len(other.numbers))
	i, j := 0, 0
	for i < len(e.numbers) || j < len(other.numbers) {
		switch {
		case j == len(other.numbers) || i < len(e.numbers) && before(e.numbers[i], other.numbers[j]):
			numbers, factors = append(numbers, e.numbers[i]), append(factors, e.factors[i])
			i++
		case i == len(e.numbers) || before(other.numbers[j], e.numbers[i]):
			numbers, factors = append(numbers, other.numbers[j]), append(factors, mul(factor, other.factors[j]))
			j++
		default:
			if f := e.factors[i] ^ mul(factor, other.factors[j]); f != 0 {
				numbers, factors = append(numbers, e.numbers[i]), append(factors, f)
			}
			i++
			j++
		}
	}
	e.numbers, e.factors = numbers, factors
	e.sum.add(factor, other.sum)
}

// solver finds the unknown packets from the repairs, by Gaussian elimination as they come. Its equations begin with
// different packets.
type solver struct {
	equations map[uint32]*equation // by the first unknown
	order     []uint32
}

// insert adds e, and reports whether it tells anything new.
func (s *solver) insert(e *equation) bool {
	for len(e.numbers) > 0 {
		e.normalize()
		other := s.equations[e.numbers[0]]
		if other == nil {
			s.equations[e.numbers[0]] = e
			return true
		}
		e.subtract(1, other)
	}
	e.sum.free()
	return false
}

// known takes a packet that is known now out of all equations.
func (s *solver) known(number uint32, packet *symbol) {
	var again []*equation
	for first, e := range s.equations {
		if e.find(number) < 0 {
			continue
		}
		e.known(number, packet)
		if first == number || len(e.numbers) == 0 {
			delete(s.equations, first)
			again = append(again, e)
		}
	}
	for _, e := range again {
		s.insert(e)
	}
}

// solve takes out the equations that tell a packet: those whose other packets the equations further on tell. What it
// costs is spent on those alone.
func (s *solver) solve() []*equation {
	firsts := s.order[:0]
	for first := range s.equations {
		firsts = append(firsts, first)
	}
	slices.SortFunc(firsts, func(a, b uint32) int { return int(int32(b - a)) })
	s.order = firsts
	var told []*equation
next:
	for _, first := range firsts {
		e := s.equations[first]
		for _, number := range e.numbers[1:] {
			if !slices.ContainsFunc(told, func(other *equation) bool { return other.numbers[0] == number }) {
				continue next
			}
		}
		for _, other := range told {
			if i := e.find(other.numbers[0]); i > 0 {
				e.sum.add(e.factors[i], other.sum)
			}
		}
		e.numbers, e.factors = e.numbers[:1], e.factors[:1]
		told = append(told, e)
	}
	for _, e := range told {
		delete(s.equations, e.numbers[0])
	}
	return told
}

// forget drops the equations that have packets before number.
func (s *solver) forget(number uint32) {
	for first, e := range s.equations {
		if before(first, number) {
			delete(s.equations, first)
			e.sum.free()
		}
	}
}
