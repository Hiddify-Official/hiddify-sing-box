package mend

import (
	"encoding/binary"
	"net"
	"sync"
	"time"
)

const (
	ringSize         = 1024           // packets kept: the ones held back, and windowMax before for the repairs
	holdPackets      = windowMax + 32 // that many after a gap, no repair covers it any more
	feedbackInterval = 40 * time.Millisecond
	unknownMost      = 256 // equations are dropped before they grow without end
)

// receiving is one direction of a session, at its receiver.
type receiving struct {
	conn *Conn

	access  sync.Mutex
	from    net.Addr
	touched time.Time
	closed  bool

	started  bool
	next     uint32 // the first that is not delivered
	end      uint32 // after the highest that came
	ring     [ringSize]*symbol
	numbers  [ringSize]uint32
	solver   solver
	gapSince time.Time
	timer    *time.Timer
	armed    bool

	highest, received uint64
	line              line
	lost, delivered   uint32
	fedAt             time.Time
	fedReceived       uint64
	statMended        uint64
}

func newReceiving(conn *Conn) *receiving {
	return &receiving{conn: conn, solver: solver{equations: make(map[uint32]*equation)}}
}

func (r *receiving) packet(number uint32) *symbol {
	if i := number % ringSize; r.ring[i] != nil && r.numbers[i] == number {
		return r.ring[i]
	}
	return nil
}

func (r *receiving) put(number uint32, packet *symbol) {
	i := number % ringSize
	if r.ring[i] != nil {
		r.ring[i].free()
	}
	r.ring[i], r.numbers[i] = packet, number
}

func (r *receiving) take(h header, body []byte, from net.Addr) {
	r.access.Lock()
	defer r.access.Unlock()
	if r.closed {
		return
	}
	now := time.Now()
	r.touched = now
	r.received++
	missed := -1 // it came late: it was counted as lost
	if h.counter > r.highest {
		if missed = 0; r.highest > 0 {
			missed = int(min(h.counter-r.highest-1, ringSize))
		}
		r.highest, r.from = h.counter, from
	}
	if h.kind == kindData {
		if len(body) < timeSize {
			return
		}
		r.line.sent(now, binary.BigEndian.Uint16(body))
		body = body[timeSize:]
	}
	r.line.count(missed)
	switch h.kind {
	case kindData:
		r.data(h.number, body)
	case kindRepair:
		r.repair(h.number, body)
	}
	r.deliver(now)
	if r.received-r.fedReceived >= 40 && now.Sub(r.fedAt) >= feedbackInterval || r.fedAt.IsZero() {
		r.fedAt, r.fedReceived = now, r.received
		r.conn.sendFeedback(r)
	}
}

func (r *receiving) begin(number uint32) {
	if !r.started {
		r.started, r.next, r.end = true, number, number
	}
	if before(number, r.next) {
		return
	}
	if ahead := number - r.next; ahead > 4*ringSize { // the line was gone
		r.lost += ahead
		r.next, r.end = number, number
	}
	for number-r.next >= ringSize-windowMax { // what is missing there is out of the ring's reach
		r.skip()
	}
}

func (r *receiving) data(number uint32, payload []byte) {
	if len(payload) > MaxPayload {
		return
	}
	r.begin(number)
	if before(number, r.next-windowMax) || r.packet(number) != nil {
		return
	}
	packet := newSymbol()
	packet.set(payload)
	r.learn(number, packet)
	if !before(number, r.end) {
		r.end = number + 1
	}
}

// learn takes a packet that came or was mended.
func (r *receiving) learn(number uint32, packet *symbol) {
	r.put(number, packet)
	r.arrived(number, packet)
	if len(r.solver.equations) > 0 {
		r.solver.known(number, packet)
		r.solve()
	}
}

func (r *receiving) repair(first uint32, body []byte) {
	if len(body) <= repairHead+lengthSize || len(body) > repairHead+symbolSize || body[0] == 0 || body[0] > windowMax {
		return
	}
	count, seed := uint32(body[0]), binary.BigEndian.Uint16(body[1:])
	last := first + count - 1
	r.begin(last)
	if before(last, r.next) {
		return // all are delivered, or given up
	}
	missing := 0
	for number := first; number != last+1; number++ {
		if r.packet(number) == nil {
			if before(number, r.next-windowMax) {
				return // that one is not looked for any more
			}
			missing++
		}
	}
	if missing == 0 {
		return
	}
	e := &equation{sum: newSymbol(), numbers: make([]uint32, 0, missing), factors: make([]byte, 0, missing)}
	e.sum.size = copy(e.sum.data[:], body[repairHead:])
	for number := first; number != last+1; number++ {
		if packet := r.packet(number); packet != nil {
			e.sum.add(coefficient(seed, number), packet)
		} else {
			e.numbers, e.factors = append(e.numbers, number), append(e.factors, coefficient(seed, number))
		}
	}
	if !before(last, r.end) {
		r.end = last + 1 // the last packets themselves are lost
	}
	if r.solver.insert(e) {
		r.solve()
	}
}

func (r *receiving) solve() {
	for _, e := range r.solver.solve() {
		number, packet := e.numbers[0], e.sum
		if packet.payload() == nil || r.packet(number) != nil {
			packet.free()
			continue
		}
		r.statMended++
		r.put(number, packet)
		r.solver.known(number, packet)
		r.arrived(number, packet)
	}
}

// arrived passes a packet on that came or was mended, unless it has to wait for its turn.
func (r *receiving) arrived(number uint32, packet *symbol) {
	late := before(number, r.next) // given up before
	if late {
		r.lost--
		r.delivered++
	}
	if late || r.conn.order == 0 {
		r.conn.pass(packet.payload(), r.from)
	}
}

// skip gives the next packet up when it is not there.
func (r *receiving) skip() {
	if packet := r.packet(r.next); packet != nil {
		r.delivered++
		if r.conn.order > 0 {
			r.conn.pass(packet.payload(), r.from)
		}
	} else {
		r.lost++
	}
	r.next++
}

func (r *receiving) deliver(now time.Time) {
	moved := false
	for before(r.next, r.end) {
		if packet := r.packet(r.next); packet == nil {
			if r.gapSince.IsZero() || moved {
				r.gapSince = now
			}
			if r.end-r.next < holdPackets {
				if r.conn.order == 0 {
					break
				}
				if wait := r.conn.order - now.Sub(r.gapSince); wait > 0 {
					r.wait(wait)
					break
				}
			}
			for before(r.next, r.end) && r.packet(r.next) == nil { // the whole gap: its packets were lost together
				r.skip()
			}
			moved = true
			continue
		}
		r.skip()
		moved = true
	}
	if !before(r.next, r.end) {
		r.gapSince = time.Time{}
	}
	if moved && len(r.solver.equations) > 0 {
		r.solver.forget(r.next - windowMax)
	}
	if len(r.solver.equations) > unknownMost {
		r.solver.forget(r.end)
	}
}

func (r *receiving) wait(after time.Duration) {
	if r.armed {
		return
	}
	r.armed = true
	if r.timer == nil {
		r.timer = time.AfterFunc(after, r.expired)
	} else {
		r.timer.Reset(after)
	}
}

func (r *receiving) expired() {
	r.access.Lock()
	defer r.access.Unlock()
	r.armed = false
	if !r.closed {
		r.deliver(time.Now())
	}
}

func (r *receiving) close() {
	r.access.Lock()
	defer r.access.Unlock()
	r.closed = true
	if r.timer != nil {
		r.timer.Stop()
	}
	for i, packet := range r.ring {
		if packet != nil {
			packet.free()
			r.ring[i] = nil
		}
	}
	for first, e := range r.solver.equations {
		e.sum.free()
		delete(r.solver.equations, first)
	}
}
