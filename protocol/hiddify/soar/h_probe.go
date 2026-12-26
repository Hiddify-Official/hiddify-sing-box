package soar

import (
	"context"

	"github.com/sagernet/sing-box/common/dnspool"
)

// probeTunnel sends the client's handshake through one resolver: it joins the pool only when the
// server's signed answer comes back. A resolver that answers ordinary names but hijacks, empties or
// drops the tunnel's (Iran's domestic ones do) answers faster than any that forwards them, so in
// the pool it got most of the queries and the tunnel stood still. One that refuses TXT but carries
// AAAA records joins only an empty pool: the client uses one record type for the whole pool.
func (h *Outbound) probeTunnel(ctx context.Context, address string) error {
	err := h.probeRecord(ctx, address, false)
	if err != nil && ctx.Err() == nil && h.PoolResolvers() == 0 && h.probeRecord(ctx, address, true) == nil {
		return nil
	}
	return err
}

func (h *Outbound) probeRecord(ctx context.Context, address string, aaaa bool) error {
	query := h.probe.Query(aaaa)
	return dnspool.TunnelProbe(ctx, h.logger, address, [][]byte{query}, func(answer []byte) error {
		return h.probe.Check(query, answer)
	}, h.options.DialerOptions)
}
