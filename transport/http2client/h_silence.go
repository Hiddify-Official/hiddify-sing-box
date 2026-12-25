package http2client

// A connection whose line was gone for a while, or that a NAT forgot, took each new stream and never answered, until TCP
// gave up after many minutes; the PING that would tell is off by default. It gets no new streams once one waited 15
// seconds for anything to come over it (see mux.HSilence), and closes with its last stream. v2raygrpc does the same.

// hRetireSilent reports whether the connection is silent, and takes it away from new streams. cc.access is held.
func (cc *clientConn) hRetireSilent() bool {
	if !cc.silence.Silent() {
		return false
	}
	cc.draining = true
	cc.writeReady.Signal()
	return true
}

// hOpened watches a new stream, whose request already wants an answer.
func (s *StreamConn) hOpened() {
	s.silence = s.conn.silence.Open()
	s.silence.Asked()
}
