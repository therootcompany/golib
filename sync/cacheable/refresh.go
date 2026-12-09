package cacheable

import (
	"context"
	"sync"
	"sync/atomic"
)

// Refresh coordinates one in-flight refresh. It is for cache implementations;
// callers normally use Cacheable rather than this type directly.
//
// Running is lock-free (atomic.Bool) so hot-path callers that only need to
// check whether a refresh is in flight never contend on the mutex. Begin,
// Finish, Current, and Stop use the mutex to publish and coordinate each
// run's Handle.
type Refresh struct {
	mu      sync.Mutex
	run     atomic.Bool
	stopped bool
	current *Handle
}

// Handle is one refresh run. Wait blocks until that exact run finishes and
// returns its outcome and error. A nil Handle waits on nothing and returns
// UpdateSkipped and nil, because nothing was attempted.
type Handle struct {
	done   chan struct{}
	status UpdateStatus
	err    error
}

// Wait blocks until this refresh run finishes or ctx is done.
//
// When the run finishes, Wait returns its outcome and error. When ctx is done
// first, it returns UpdateUnknown and ctx.Err(): the run may still complete
// successfully after this caller gave up, so its outcome is unknown *to this
// caller* - not failed. Waiting on a nil Handle returns UpdateSkipped and nil:
// no run, so nothing was attempted.
func (h *Handle) Wait(ctx context.Context) (UpdateStatus, error) {
	if h == nil {
		return UpdateSkipped, nil
	}
	select {
	case <-ctx.Done():
		return UpdateUnknown, ctx.Err()
	case <-h.done:
		return h.status, h.err
	}
}

// Begin claims the refresh slot and returns the Handle for that run. It returns
// nil when a refresh is already running or the coordinator is stopped; callers
// that lose the race use Current to get the run that is in flight.
func (r *Refresh) Begin() *Handle {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopped || r.run.Load() {
		return nil
	}
	h := &Handle{done: make(chan struct{})}
	r.current = h
	r.run.Store(true)
	return h
}

// Current returns the Handle of the refresh in flight, or nil when none is
// running. A source's Revalidate uses this so a caller that did not start the
// run can still wait on it.
func (r *Refresh) Current() *Handle {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.current
}

// Finish ends the current run with the given outcome and error, releases the
// slot, and publishes the result. Both are written before the done channel
// closes, so waiters see them.
func (r *Refresh) Finish(status UpdateStatus, err error) {
	r.mu.Lock()
	h := r.current
	r.current = nil
	r.run.Store(false)
	r.mu.Unlock()
	if h == nil {
		return
	}
	h.status = status
	h.err = err
	close(h.done)
}

// Running reports whether a refresh is in flight. It is lock-free.
func (r *Refresh) Running() bool {
	return r.run.Load()
}

// Stop prevents future refreshes and waits for the current refresh, if any.
// The caller supplies the shutdown deadline. If the refresh finishes before
// that deadline, Stop returns its update error; otherwise it returns ctx.Err().
func (r *Refresh) Stop(ctx context.Context) error {
	r.mu.Lock()
	r.stopped = true
	h := r.current
	r.mu.Unlock()
	if h == nil {
		return nil
	}
	_, err := h.Wait(ctx)
	return err
}
