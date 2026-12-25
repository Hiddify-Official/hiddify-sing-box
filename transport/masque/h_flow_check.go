package masque

import (
	"context"
	"net/netip"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

// The flow check: some filters (seen on an Iranian line in December 2026) let a UDP flow to WARP through and cut it
// after 100 to 120 packets towards the server. The handshake, the DNS answers and even a download of 100 KB pass,
// and the tunnel is dead a moment later. About one flow in six is never cut. What is decided for a flow holds for
// its ports for some minutes, so the same ports again are of no use, and another flow to the same server may be.
//
// So a leg sends more packets than that at once, small ones that nothing answers, and then has to bring one more
// DNS answer. It costs about 25 KB and half a second. A leg that fails is searched for among many (h_flow_search.go).

const (
	// DefaultDataCheckPackets is well past where the flows were cut.
	DefaultDataCheckPackets = 200

	flowCheckResend = 300 * time.Millisecond
)

// flowCheckPause is between two packets: QUIC puts those that wait together into one, and the filter counts what is
// on the wire.
const flowCheckPause = 2 * time.Millisecond

// flowCheckTimeout is how long the answer after the packets may take. Variable for the tests.
var flowCheckTimeout = 2 * time.Second

// The packets go to addresses for documentation, so the server drops them.
var (
	fillerIPv4 = netip.MustParseAddr("192.0.2.1")
	fillerIPv6 = netip.MustParseAddr("2001:db8::1")
)

// checkFlow is (*Tunnel).checkFlow; tests replace it.
var checkFlow = (*Tunnel).checkFlow

// flowCutError is a leg that worked and was then cut off.
type flowCutError struct{ error }

func (e *flowCutError) Unwrap() error { return e.error }

// checkFlow runs the flow check on conn, as checkData does its part.
func (e *Tunnel) checkFlow(ctx context.Context, conn dataConn, closeConn func()) error {
	options := e.options.DataCheck
	options.Answers, options.Resend = 1, flowCheckResend
	options.Timeout = time.Duration(options.Packets)*flowCheckPause + flowCheckTimeout
	err := e.checkAnswers(ctx, conn, closeConn, options, options.Packets)
	if err != nil && ctx.Err() == nil {
		return &flowCutError{E.Cause(err, "the connection was cut off within ", options.Packets, " packets")}
	}
	return err
}

// writeFillers writes count small packets, and reports false when done or conn ended before.
func writeFillers(conn dataConn, source netip.Addr, port uint16, id uint16, count int, done <-chan struct{}) bool {
	if count <= 0 {
		return true
	}
	destination := fillerIPv4
	if source.Is6() {
		destination = fillerIPv6
	}
	ticker := time.NewTicker(flowCheckPause)
	defer ticker.Stop()
	for range count {
		if _, err := conn.WritePacket(buildDNSProbe(source, destination, port, id)); err != nil {
			return false
		}
		select {
		case <-done:
			return false
		case <-ticker.C:
		}
	}
	return true
}
