// Package startwait lets the first connections wait for a tunnel that is starting.
//
// The inbounds take connections some hundred milliseconds before a tunnel is up, and right after a
// start apps open many. Each was refused with "not ready yet", and the app showed an error or waited
// long before it tried again. Now those of the first moments wait. After that a tunnel that is not up
// refuses at once as before: groups and the DNS go on to the next member. Its status does not change.
package startwait

import (
	"context"
	"sync/atomic"
	"time"
)

// Limit is how long after its start a tunnel is waited for. A variable for the tests.
var Limit = 3 * time.Second

// Window is the time in which connections wait. The zero value is closed.
type Window struct {
	until atomic.Pointer[time.Time]
}

// Open is called when the start begins, and again when the tunnel begins to connect.
func (w *Window) Open() {
	until := time.Now().Add(Limit)
	w.until.Store(&until)
}

// Wait reports whether the tunnel came up in time. ready waits for that until its context ends, and
// fails when the first attempt to connect has: then nothing more is waited for.
func (w *Window) Wait(ctx context.Context, ready func(ctx context.Context) error) bool {
	until := w.until.Load()
	if until == nil || !time.Now().Before(*until) {
		return false
	}
	ctx, cancel := context.WithDeadline(ctx, *until)
	defer cancel()
	return ready(ctx) == nil
}
