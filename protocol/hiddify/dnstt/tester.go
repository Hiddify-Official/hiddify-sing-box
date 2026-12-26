package dnstt

import (
	"context"
	"slices"
	"time"

	"github.com/sagernet/sing-box/common/dnspool"
	"github.com/sagernet/sing/common/batch"
)

// historyKey names the saved resolver scores; each record type keeps its own.
func (h *Outbound) historyKey() string {
	return "dnstt_resolvers" + h.options.RecordType
}

func (h *Outbound) loadHistory() *dnspool.History {
	return dnspool.LoadHistory(h.cache, h.historyKey())
}

func (h *Outbound) saveHistory(his *dnspool.History) {
	his.Save(h.cache, h.historyKey(), h.logger)
}

func (h *Outbound) startTestResolver() error {
	history := h.loadHistory()
	defer h.saveHistory(history)

	// smart_pool.discovery: how many resolvers to keep, how many tested at once, and the gap
	// between two tests
	discovery := h.options.SmartPool.DiscoveryOptions()
	want, concurrency := 10, 100
	if discovery.Want > 0 {
		want = discovery.Want
	}
	if discovery.Concurrency > 0 {
		concurrency = discovery.Concurrency
	}
	b, _ := batch.New(h.ctx, batch.WithConcurrencyNum[any](concurrency))

	// the shared order: built-in resolvers first, then by saved score, equals shuffled
	ordered := slices.Clone(h.candidateResolvers)
	history.Sort(ordered)

	for i, candidate := range ordered {
		resolver, err := getResolver(h.options, candidate.Address)
		if err != nil {
			continue // the written ones were checked
		}
		if h.dialerControl != nil {
			resolver.DialerControl = h.dialerControl
		}

		if discovery.Pace > 0 && i > 0 {
			select {
			case <-h.ctx.Done():
				return h.ctx.Err()
			case <-time.After(discovery.Pace.Build()):
			}
		}
		select {
		case <-h.ctx.Done():
			return h.ctx.Err()
		default:
		}

		b.Go(resolver.ResolverAddr, func() (any, error) {
			h.mu.Lock()
			resCount := len(h.resolvers)
			h.mu.Unlock()
			if resCount > want {
				return nil, nil
			}

			// stop if context cancelled
			select {
			case <-h.ctx.Done():
				return nil, h.ctx.Err()
			default:
			}

			err := h.testResolver(h.ctx, candidate)
			if err == nil {
				history.Record(candidate.Address, 1)
				h.logger.InfoContext(h.ctx, "resolver ", resolver.ResolverAddr, " is working and added to the pool")
				h.addResolver(resolver)
				if h.isReady() {
					h.saveHistory(history)
				}
			} else {
				history.Record(candidate.Address, -3)
				h.logger.WarnContext(h.ctx, "resolver ", resolver.ResolverAddr, " failed: ", err)
			}

			return nil, nil
		})
	}

	return b.Wait()
}

// testResolver says whether a resolver carries the tunnel: a tunnel to the server is set up through it.
func (h *Outbound) testResolver(ctx context.Context, candidate dnspool.Candidate) error {
	if err := dnspool.PreTest(ctx, h.logger, candidate, h.options.PreTestDomain, h.options.PreTestRecordType, h.options.DialerOptions); err != nil {
		return err
	}
	if err := h.testPoll(ctx, candidate.Address); err != nil {
		return err
	}
	select { // a tunnel is a hundred goroutines and sockets
	case h.testSlots <- struct{}{}:
		defer func() { <-h.testSlots }()
	case <-ctx.Done():
		return ctx.Err()
	}
	return h.testTunnel(candidate.Address)
}
