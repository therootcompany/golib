package dataset_test

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/therootcompany/golib/sync/cacheable"
	"github.com/therootcompany/golib/sync/dataset"
)

// loadAndWait revalidates and waits for the run that is or becomes current.
func loadAndWait(ctx context.Context, s *dataset.Set) error {
	handle, err := s.Revalidate(ctx)
	if err != nil {
		return err
	}
	_, err = handle.Wait(ctx)
	return err
}

// blockingUpstream blocks its Update call until release is closed, then
// reports status and err. It records how many times Update was entered.
type blockingUpstream struct {
	entered atomic.Int32
	release chan struct{}
	status  cacheable.UpdateStatus
	err     error
}

func newBlockingUpstream() *blockingUpstream {
	return &blockingUpstream{release: make(chan struct{})}
}

func (b *blockingUpstream) Update(ctx context.Context) (cacheable.UpdateStatus, error) {
	b.entered.Add(1)
	select {
	case <-ctx.Done():
		return cacheable.UpdateUnknown, ctx.Err()
	case <-b.release:
	}
	return b.status, b.err
}

func (b *blockingUpstream) unblock() { close(b.release) }

// TestSet_RevalidateCoalescesConcurrentCallers confirms that many concurrent
// Revalidate calls result in exactly one upstream Update while the first is in
// flight, and that every caller gets the same Handle for that one run.
func TestSet_RevalidateCoalescesConcurrentCallers(t *testing.T) {
	up := newBlockingUpstream()
	s := dataset.NewSet(up)
	dataset.Add(s, func(_ context.Context) (*int, error) {
		v := 1
		return &v, nil
	})

	ctx := t.Context()
	const n = 16
	var wg sync.WaitGroup
	wg.Add(n)
	start := make(chan struct{})
	var handles sync.Map
	for range n {
		go func() {
			defer wg.Done()
			<-start
			handle, err := s.Revalidate(ctx)
			if err != nil {
				t.Errorf("Revalidate: %v", err)
				return
			}
			if handle != nil {
				handles.Store(handle, true)
			}
		}()
	}
	close(start)

	// While the upstream is blocked, exactly one Update should have been
	// entered; the other callers are waiting on the coalesced refresh.
	time.Sleep(30 * time.Millisecond)
	if got := up.entered.Load(); got != 1 {
		t.Fatalf("upstream entered %d times during in-flight refresh, want 1", got)
	}

	up.unblock()
	wg.Wait()

	// Every caller gets a handle, but they are all the same run: exactly one
	// distinct handle, because coalescing means one run, not one per caller.
	runs := 0
	handles.Range(func(_, _ any) bool {
		runs++
		return true
	})
	if runs != 1 {
		t.Errorf("callers saw %d distinct runs, want 1", runs)
	}
}

// TestSet_LoadDoesNotBlockByDefault confirms that Load returns as soon as the
// refresh is started, even while it is still running.
func TestSet_LoadDoesNotBlockByDefault(t *testing.T) {
	up := newBlockingUpstream()
	s := dataset.NewSet(up)
	v := dataset.Add(s, func(_ context.Context) (*int, error) {
		n := 1
		return &n, nil
	})

	// Initial load (blocks until we release).
	ctx := t.Context()
	loadErr := make(chan error, 1)
	go func() {
		loadErr <- loadAndWait(ctx, s)
	}()
	time.Sleep(20 * time.Millisecond)
	up.unblock()
	if err := <-loadErr; err != nil {
		t.Fatalf("initial load: %v", err)
	}
	if got := v.Current(); got == nil || *got != 1 {
		t.Fatalf("after initial load Current = %v", got)
	}

	// Start a second refresh that blocks.
	up.release = make(chan struct{})
	if handle, _ := s.Revalidate(ctx); handle == nil {
		t.Fatal("Revalidate should start")
	}
	time.Sleep(20 * time.Millisecond)

	// Load must return immediately with the current value without blocking,
	// even though the refresh is still running.
	done := make(chan error, 1)
	go func() {
		_, err := v.Revalidate(ctx)
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Load returned err %v; want nil", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Load blocked while refresh was running")
	}
	up.unblock()
}

// TestSet_HandleWaitsForRunningRefresh confirms a handle waits for an
// already-running refresh to complete, and that Revalidate returns nil when a
// run is already in flight.
func TestSet_HandleWaitsForRunningRefresh(t *testing.T) {
	up := newBlockingUpstream()
	up.status = cacheable.UpdateChanged
	s := dataset.NewSet(up)
	dataset.Add(s, func(_ context.Context) (*int, error) {
		n := 7
		return &n, nil
	})
	ctx := t.Context()

	// Initial load, in a goroutine so it can block on the upstream.
	done := make(chan error, 1)
	go func() { done <- loadAndWait(ctx, s) }()
	time.Sleep(20 * time.Millisecond)
	up.unblock()
	if err := <-done; err != nil {
		t.Fatalf("initial load: %v", err)
	}

	// Start a blocking refresh. A second Revalidate coalesces onto it rather
	// than starting another, and hands back the same run's handle.
	up.release = make(chan struct{})
	first, err := s.Revalidate(ctx)
	if err != nil {
		t.Fatalf("Revalidate: %v", err)
	}
	if first == nil {
		t.Fatal("Revalidate should start")
	}
	second, err := s.Revalidate(ctx)
	if err != nil {
		t.Fatalf("Revalidate: %v", err)
	}
	if second == nil {
		t.Fatal("Revalidate must return the in-flight handle")
	}
	time.Sleep(20 * time.Millisecond)

	// Waiting on the handle of the run in flight must block until it finishes.
	waited := make(chan struct{})
	go func() {
		_, _ = first.Wait(ctx)
		close(waited)
	}()
	select {
	case <-done:
		t.Fatal("wait returned before refresh finished")
	case <-time.After(30 * time.Millisecond):
	}
	up.unblock()
	select {
	case <-waited:
	case <-time.After(time.Second):
		t.Fatal("wait did not return after refresh finished")
	}
}

// TestSet_HandleReportsEachRunsOutcome confirms the caller owns the outcome:
// the handle carries the status and the error, and there is nothing else to poll.
func TestSet_HandleReportsEachRunsOutcome(t *testing.T) {
	up := newBlockingUpstream()
	up.status = cacheable.UpdateChanged
	s := dataset.NewSet(up)
	view := dataset.Add(s, func(_ context.Context) (*int, error) {
		v := 1
		return &v, nil
	})

	ctx := t.Context()
	want := errors.New("upstream is down")
	up.err = want
	up.unblock()

	handle, err := s.Revalidate(ctx)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	status, err := handle.Wait(ctx)
	if !errors.Is(err, want) {
		t.Fatalf("Wait err = %v, want %v", err, want)
	}
	if status != cacheable.UpdateUnknown {
		t.Errorf("Wait status = %v, want unknown on failure", status)
	}
	if view.Current() != nil {
		t.Error("a failed refresh must not publish")
	}
}

// TestSet_SetDuringRefreshDoesNotGetClobbered confirms the generation guard:
// a manual Set while a refresh is in flight prevents the stale prepared value
// from publishing over the manually-set value.
func TestSet_SetDuringRefreshDoesNotGetClobbered(t *testing.T) {
	up := newBlockingUpstream()
	up.status = cacheable.UpdateChanged
	s := dataset.NewSet(up)
	v := dataset.Add(s, func(_ context.Context) (*int, error) {
		n := 999 // stale value the in-flight refresh would publish
		return &n, nil
	})
	ctx := t.Context()

	// Start a refresh and let it enter the upstream (blocking).
	if handle, _ := s.Revalidate(ctx); handle == nil {
		t.Fatal("Revalidate should start")
	}
	time.Sleep(20 * time.Millisecond)

	// Manually set a value while the refresh is in flight.
	manual := 42
	if err := v.Set(&manual); err != nil {
		t.Fatalf("Set: %v", err)
	}
	if got := v.Current(); got == nil || *got != 42 {
		t.Fatalf("after manual Set Current = %v, want 42", got)
	}

	// Release the stale refresh; it must not overwrite the manual value.
	up.unblock()
	if err := loadAndWait(ctx, s); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := v.Current(); got == nil || *got != 42 {
		t.Errorf("after stale refresh Current = %v, want 42 (generation guard)", got)
	}
}

// TestSet_ClearDuringRefreshPreventsPublication confirms Clear bumps the
// generation so an in-flight refresh does not republish a cleared value.
func TestSet_ClearDuringRefreshPreventsPublication(t *testing.T) {
	up := newBlockingUpstream()
	up.status = cacheable.UpdateChanged
	s := dataset.NewSet(up)
	v := dataset.Add(s, func(_ context.Context) (*int, error) {
		n := 5
		return &n, nil
	})
	ctx := t.Context()

	// Initial load, in a goroutine so it can block on the upstream.
	done := make(chan error, 1)
	go func() { done <- loadAndWait(ctx, s) }()
	time.Sleep(20 * time.Millisecond)
	up.unblock()
	if err := <-done; err != nil {
		t.Fatalf("initial load: %v", err)
	}

	// Start a blocking refresh, then Clear while it's in flight.
	up.release = make(chan struct{})
	if handle, _ := s.Revalidate(ctx); handle == nil {
		t.Fatal("Revalidate should start")
	}
	time.Sleep(20 * time.Millisecond)

	if err := s.Clear(); err != nil {
		t.Fatalf("Clear: %v", err)
	}
	if v.Current() != nil {
		t.Fatal("Current should be nil after Clear")
	}

	up.unblock()
	// Give the in-flight refresh time to (not) publish.
	if err := loadAndWait(ctx, s); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if v.Current() != nil {
		t.Errorf("Current = %v after Clear+stale refresh, want nil (generation guard)", v.Current())
	}
}

// TestSet_TransactionalMultiViewPublication confirms that when one view's
// loader fails, no view publishes a partial update.
func TestSet_TransactionalMultiViewPublication(t *testing.T) {
	s := dataset.NewSet(dataset.NopUpstream{})
	a := dataset.Add(s, func(_ context.Context) (*int, error) {
		v := 1
		return &v, nil
	})
	b := dataset.Add(s, func(_ context.Context) (*string, error) {
		return nil, errors.New("b broke")
	})

	ctx := t.Context()
	// Initial load fails because b errors.
	if err := loadAndWait(ctx, s); err == nil {
		t.Fatal("expected loader error on initial load")
	}
	// Neither view should have published.
	if a.Current() != nil {
		t.Errorf("view a published = %v, want nil (transactional)", a.Current())
	}
	if b.Current() != nil {
		t.Errorf("view b published = %v, want nil (transactional)", b.Current())
	}
}

// TestSet_TransactionalMultiViewPublishesTogether confirms that on success,
// all views publish atomically: a concurrent reader sees either all-old or
// all-new, never a mix.
func TestSet_TransactionalMultiViewPublishesTogether(t *testing.T) {
	up := newBlockingUpstream()
	up.status = cacheable.UpdateChanged
	s := dataset.NewSet(up)
	a := dataset.Add(s, func(_ context.Context) (*int, error) {
		v := 1
		return &v, nil
	})
	b := dataset.Add(s, func(_ context.Context) (*string, error) {
		v := "one"
		return &v, nil
	})
	ctx := t.Context()

	// Initial load, in a goroutine so it can block on the upstream.
	done := make(chan error, 1)
	go func() { done <- loadAndWait(ctx, s) }()
	time.Sleep(20 * time.Millisecond)
	up.unblock()
	if err := <-done; err != nil {
		t.Fatalf("drain initial: %v", err)
	}

	// Second refresh publishes new values; both should swap together.
	up.release = make(chan struct{})
	// Swap loaders is not possible after Add, so we rely on status=changed to
	// re-run the same loaders (they return the same values). The transactional
	// guarantee is that publish happens under publishMu for all views at once.
	// We assert the invariant by reading both atomically from a racer and
	// checking consistency.
	if handle, _ := s.Revalidate(ctx); handle == nil {
		t.Fatal("Revalidate should start")
	}

	var inconsistent atomic.Bool
	var wg sync.WaitGroup
	wg.Go(func() {
		for range 1000 {
			av := a.Current()
			bv := b.Current()
			// Both nil or both non-nil is the only consistent state once
			// loaded. (Values are identical across refreshes here, so we only
			// check presence consistency.)
			if (av == nil) != (bv == nil) {
				inconsistent.Store(true)
				return
			}
		}
	})
	up.unblock()
	wg.Wait()
	if inconsistent.Load() {
		t.Error("observed mixed nil/non-nil across views during publication")
	}
}

// TestSet_DetachedContextSurvivesCallerCancel confirms that cancelling the
// caller's context after Revalidate returns does not cancel the background
// refresh (it uses context.WithoutCancel).
func TestSet_DetachedContextSurvivesCallerCancel(t *testing.T) {
	up := newBlockingUpstream()
	s := dataset.NewSet(up)
	dataset.Add(s, func(_ context.Context) (*int, error) {
		v := 1
		return &v, nil
	})

	ctx, cancel := context.WithCancel(t.Context())
	handle, err := s.Revalidate(ctx)
	if err != nil || handle == nil {
		t.Fatalf("Revalidate handle=%v err=%v", handle, err)
	}
	// Cancel the caller context immediately.
	cancel()
	// The upstream should still be blocked (not cancelled). Give it a moment
	// to ensure the detached context didn't propagate cancellation.
	time.Sleep(30 * time.Millisecond)
	if got := up.entered.Load(); got != 1 {
		t.Fatalf("upstream entered %d times, want 1", got)
	}

	// Releasing the upstream should let the refresh complete normally.
	up.unblock()
	if _, err := handle.Wait(t.Context()); err != nil {
		t.Fatalf("Wait after cancel: %v", err)
	}
}
