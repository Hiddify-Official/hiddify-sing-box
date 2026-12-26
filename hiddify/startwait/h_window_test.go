package startwait

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestH_Window(t *testing.T) {
	limit := Limit
	defer func() { Limit = limit }()
	Limit = 200 * time.Millisecond
	ctx := context.Background()
	up := make(chan struct{})
	ready := func(ctx context.Context) error {
		select {
		case <-up:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	var window Window
	started := time.Now()
	require.False(t, window.Wait(ctx, ready), "never started")
	require.Less(t, time.Since(started), Limit/2)

	window.Open()
	require.False(t, window.Wait(ctx, func(context.Context) error { return errors.New("refused") }), "a failed attempt is not waited out")
	require.Less(t, time.Since(started), Limit/2)
	require.False(t, window.Wait(ctx, ready))
	require.GreaterOrEqual(t, time.Since(started), Limit)
	started = time.Now()
	require.False(t, window.Wait(ctx, ready), "over")
	require.Less(t, time.Since(started), Limit/2)

	window.Open()
	time.AfterFunc(Limit/4, func() { close(up) })
	require.True(t, window.Wait(ctx, ready))
}
