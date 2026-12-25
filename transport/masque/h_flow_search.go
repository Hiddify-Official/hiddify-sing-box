package masque

import (
	"context"
	"errors"
	"net"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

// The search for a flow that is not cut (see h_flow_check.go). Connecting again one after the other found one after
// half a minute on average, as each cut takes seconds to notice. The server takes several connections of a device at
// once, so after the first cut the tunnel makes DataCheck.Flows at a time, each from a socket of its own, and keeps
// the first that passes. From then on it starts that way, until the network changes.
//
// The flows go to the servers of FlowServers in turn: on that line all flows to 162.159.198.2 were cut, some 200 of
// them, and to 162.159.198.1, 162.159.199.1 and 162.159.199.2 one passed after 0 to 11.

const (
	// DefaultDataCheckFlows is how many connections the search makes at once.
	DefaultDataCheckFlows = 6
	// flowSearchMost is how many it makes to one endpoint: with one good flow in six, 1 % of the searches fail.
	flowSearchMost = 24
)

// connectLegSearching is connectLegRetrying, on many flows when they are cut.
func (e *Tunnel) connectLegSearching(ctx context.Context, http2 bool) (*connection, net.Addr, time.Duration, error) {
	search := e.searchesFlow(http2)
	if !search || !e.flowsCut.Load() {
		conn, endpoint, elapsed, err := e.connectLegRetrying(ctx, http2)
		var cut *flowCutError
		if !search || !errors.As(err, &cut) || ctx.Err() != nil {
			return conn, endpoint, elapsed, err
		}
		e.setFlowsCut(true)
		e.logger.InfoContext(e.ctx, "MASQUE: ", endpoint, ": ", err, "; looking for one that is not, ", e.options.DataCheck.Flows, " at a time")
	}
	return e.searchFlow(ctx)
}

// SetFlowsCut tells before the tunnel starts whether the line cut connections off when it was last seen: the tunnel
// then searches at once. changed is called with what it sees itself.
func (e *Tunnel) SetFlowsCut(cut bool, changed func(cut bool)) {
	e.flowsCut.Store(cut)
	e.onFlowsCut = changed
}

func (e *Tunnel) setFlowsCut(cut bool) {
	if e.flowsCut.Swap(cut) != cut && e.onFlowsCut != nil {
		e.onFlowsCut(cut)
	}
}

type flowEndpointKey struct{}

// flowEndpoint is the endpoint of ctx, a flow's, or else endpoint.
func flowEndpoint(ctx context.Context, endpoint net.Addr) net.Addr {
	if own, loaded := ctx.Value(flowEndpointKey{}).(net.Addr); loaded {
		return own
	}
	return endpoint
}

// searchesFlow reports whether the tunnel looks for a flow that is not cut.
func (e *Tunnel) searchesFlow(http2 bool) bool {
	check := e.options.DataCheck
	return !http2 && check.Enabled && check.Packets > 0 && check.Flows > 1
}

// flowEndpoints are the endpoints the search goes to: the one in use, and the same port of the other servers.
func (e *Tunnel) flowEndpoints() []net.Addr {
	e.endpointAccess.Lock()
	defer e.endpointAccess.Unlock()
	endpoints := []net.Addr{e.options.Endpoint}
	if e.options.FlowServers != nil {
		endpoints = append(endpoints, e.options.FlowServers(e.options.Endpoint)...)
	}
	return endpoints
}

// SetFlowServers sets FlowServers (see TunnelOptions) before the tunnel starts.
func (e *Tunnel) SetFlowServers(flowServers func(endpoint net.Addr) []net.Addr) {
	e.endpointAccess.Lock()
	defer e.endpointAccess.Unlock()
	e.options.FlowServers = flowServers
}

type flowResult struct {
	legResult
	flow int
}

func (e *Tunnel) searchFlow(ctx context.Context) (*connection, net.Addr, time.Duration, error) {
	var (
		results   = make(chan flowResult, flowSearchMost)
		endpoints = e.flowEndpoints()
		cancels   []context.CancelFunc // of each flow: the one that is kept may live on its context (a detour's)
		pending   int
		cuts      int
		last      flowResult
	)
	connect := func() {
		flow := len(cancels)
		flowCtx, cancel := context.WithCancel(context.WithValue(ctx, flowEndpointKey{}, endpoints[flow%len(endpoints)]))
		cancels = append(cancels, cancel)
		pending++
		go func() {
			conn, endpoint, elapsed, err := e.connectLegRetrying(flowCtx, false)
			results <- flowResult{legResult{false, conn, endpoint, elapsed, err}, flow}
		}()
	}
	// end gives up all flows but keep, and closes those that still connect
	end := func(keep int) {
		for flow, cancel := range cancels {
			if flow != keep {
				cancel()
			}
		}
		go func(pending int) {
			for ; pending > 0; pending-- {
				if result := <-results; result.conn != nil {
					result.conn.close()
				}
			}
		}(pending)
	}
	for range min(e.options.DataCheck.Flows, flowSearchMost) {
		connect()
	}
	for pending > 0 {
		select {
		case <-ctx.Done():
			end(-1)
			return nil, last.endpoint, 0, ctx.Err()
		case last = <-results:
		}
		pending--
		if last.err == nil {
			end(last.flow)
			e.endpointAccess.Lock()
			e.options.Endpoint = last.endpoint
			e.endpointAccess.Unlock()
			if cuts == 0 && pending == e.options.DataCheck.Flows-1 { // the first of them passed: it may be the line that changed
				e.setFlowsCut(false)
			}
			e.logger.InfoContext(e.ctx, "MASQUE: a connection to ", last.endpoint, " is not cut off, after ", cuts, " that were")
			return last.conn, last.endpoint, last.elapsed, nil
		}
		cancels[last.flow]()
		e.logger.DebugContext(e.ctx, "MASQUE: connection ", last.flow+1, " to ", last.endpoint, " failed: ", last.err)
		var cut *flowCutError
		if errors.As(last.err, &cut) {
			cuts++
		}
		// when none of the first ones got as far as the check, more would not either
		if len(cancels) < flowSearchMost && (cuts > 0 || len(cancels)-pending < e.options.DataCheck.Flows) {
			connect()
		}
	}
	end(-1)
	return nil, last.endpoint, last.elapsed, E.Cause(last.err, "none of ", len(cancels), " connections works")
}
