package mend

import "time"

// line tells the packets that a line loses from those that did not fit into it. A queue that fills up delays the packets
// before it drops some. The delay is measured against the shortest of the last seconds, so the clocks need not agree.
type line struct {
	began                bool
	least, leastNext     int16 // the shortest delay of this span and of the last one
	most, mostNext       int16 // and the longest queue
	spanSince            time.Time
	queue                int16 // of the last packet, in ms
	came, missed         uint32
	fullCame, fullMissed uint32
}

const (
	lineSpan   = 5 * time.Second
	queueLeast = 8 // ms: less is noise
)

func (l *line) sent(now time.Time, at uint16) {
	delay := int16(uint16(now.Sub(epoch).Milliseconds()) - at)
	if !l.began {
		l.began, l.spanSince = true, now
		l.least, l.leastNext = delay, delay
	}
	if now.Sub(l.spanSince) > lineSpan {
		l.spanSince = now
		l.least, l.leastNext = l.leastNext, delay
		l.most, l.mostNext = l.mostNext, 0
	}
	l.leastNext = earlier(l.leastNext, delay)
	l.least = earlier(l.least, l.leastNext)
	l.queue = delay - l.least
	l.mostNext = max(l.mostNext, l.queue)
	l.most = max(l.most, l.mostNext)
}

func earlier(a, b int16) int16 {
	if a-b < 0 { // they wrap
		return a
	}
	return b
}

// count takes a packet that came, and how many were missed before it.
func (l *line) count(missed int) {
	if l.queue > queueLeast && l.queue > l.most/2 { // full, or nearly
		l.fullCame++
		l.fullMissed += uint32(missed)
	} else {
		l.came++
		l.missed += uint32(missed)
	}
}
