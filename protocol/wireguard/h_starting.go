package wireguard

import "context"

// hWaitStarted reports whether the device is running, and waits for it while the endpoint starts.
func (w *Endpoint) hWaitStarted(ctx context.Context) bool {
	return w.started.Load() || w.hStarting.Wait(ctx, func(ctx context.Context) error {
		select {
		case <-w.hStarted:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}) && w.started.Load()
}
