package cacheable

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestRefresh_BeginCoalesces confirms only one caller wins Begin while work is
// running; every other caller gets a nil Handle. This is the stampede-protection
// contract.
func TestRefresh_BeginCoalesces(t *testing.T) {
	var r Refresh
	if r.Begin() == nil {
		t.Fatal("first Begin must return a Handle")
	}
	for range 10 {
		if r.Begin() != nil {
			t.Fatal("concurrent Begin must return a nil Handle while running")
		}
	}
	if !r.Running() {
		t.Fatal("Running must be true after Begin")
	}
	r.Finish(UpdateUnchanged, nil)
	if r.Running() {
		t.Fatal("Running must be false after Finish")
	}
	if r.Current() != nil {
		t.Fatal("Current must be nil after Finish")
	}
}

// TestRefresh_BeginAgainAfterFinish confirms the slot is reusable.
func TestRefresh_BeginAgainAfterFinish(t *testing.T) {
	var r Refresh
	if r.Begin() == nil {
		t.Fatal("Begin must succeed on an idle coordinator")
	}
	r.Finish(UpdateUnchanged, nil)
	if r.Begin() == nil {
		t.Fatal("Begin must succeed after a finished refresh")
	}
	r.Finish(UpdateUnchanged, nil)
}

// TestHandle_WaitBlocksUntilFinish confirms Wait blocks and then returns the
// refresh error.
func TestHandle_WaitBlocksUntilFinish(t *testing.T) {
	var r Refresh
	h := r.Begin()

	want := errors.New("boom")
	go func() {
		time.Sleep(20 * time.Millisecond)
		r.Finish(UpdateChanged, want)
	}()

	if _, err := h.Wait(context.Background()); !errors.Is(err, want) {
		t.Errorf("Wait err = %v, want %v", err, want)
	}
}

// TestHandle_WaitNilIsNoop confirms a caller that never started a run can still
// wait safely.
func TestHandle_WaitNilIsNoop(t *testing.T) {
	var h *Handle
	status, err := h.Wait(context.Background())
	if err != nil {
		t.Errorf("Wait on nil Handle err = %v, want nil", err)
	}
	// A nil Handle means nothing was attempted, which is Skipped, not Unknown:
	// UpdateUnknown is reserved for an attempt that failed.
	if status != UpdateSkipped {
		t.Errorf("Wait on nil Handle status = %v, want skipped", status)
	}
}

// TestHandle_WaitManyCallers confirms many concurrent waiters of the same run
// all observe the single Finish.
func TestHandle_WaitManyCallers(t *testing.T) {
	var r Refresh
	h := r.Begin()

	const n = 20
	var wg sync.WaitGroup
	errs := make([]error, n)
	start := make(chan struct{})
	wg.Add(n)
	for i := range n {
		go func(i int) {
			defer wg.Done()
			<-start
			_, errs[i] = h.Wait(context.Background())
		}(i)
	}
	close(start)

	time.Sleep(20 * time.Millisecond)
	want := errors.New("fail")
	r.Finish(UpdateChanged, want)
	wg.Wait()

	for i, err := range errs {
		if !errors.Is(err, want) {
			t.Errorf("waiter %d err = %v, want %v", i, err, want)
		}
	}
}

// TestHandle_WaitKeepsItsRefreshResult confirms a Handle reports the outcome of
// the run it belongs to, even when the next refresh starts immediately.
func TestHandle_WaitKeepsItsRefreshResult(t *testing.T) {
	var r Refresh
	first := r.Begin()
	if first == nil {
		t.Fatal("initial Begin must succeed")
	}

	const n = 64
	results := make(chan error, n)
	for range n {
		go func() {
			_, err := first.Wait(context.Background())
			results <- err
		}()
	}
	time.Sleep(10 * time.Millisecond)

	firstErr := errors.New("first refresh failed")
	r.Finish(UpdateChanged, firstErr)
	second := r.Begin()
	if second == nil {
		t.Fatal("second Begin must succeed")
	}
	r.Finish(UpdateChanged, errors.New("second refresh failed"))

	for range n {
		if err := <-results; !errors.Is(err, firstErr) {
			t.Errorf("old waiter got %v, want %v", err, firstErr)
		}
	}
}

// TestRefresh_CurrentIsNilAtRest confirms Current reports nothing when no run is
// in flight, so a source's Revalidate can return nil only in that case.
func TestRefresh_CurrentIsNilAtRest(t *testing.T) {
	var r Refresh
	if h := r.Current(); h != nil {
		t.Fatal("Current must be nil before any run")
	}

	h := r.Begin()
	if h == nil {
		t.Fatal("Begin must succeed")
	}
	r.Finish(UpdateChanged, nil)
	if h2 := r.Current(); h2 != nil {
		t.Fatal("Current must be nil once the run finished")
	}
}

// TestRefresh_CurrentReturnsInFlightHandle confirms a caller that lost Begin can
// still wait on the run that is actually running.
func TestRefresh_CurrentReturnsInFlightHandle(t *testing.T) {
	var r Refresh
	if r.Begin() == nil {
		t.Fatal("first Begin must succeed")
	}
	lost := r.Begin()
	if lost != nil {
		t.Fatal("second Begin must return nil while a run is in flight")
	}
	h := r.Current()
	if h == nil {
		t.Fatal("Current must return the in-flight Handle")
	}
	want := errors.New("in flight")
	go func() {
		time.Sleep(10 * time.Millisecond)
		r.Finish(UpdateChanged, want)
	}()
	if _, err := h.Wait(context.Background()); !errors.Is(err, want) {
		t.Errorf("Current handle err = %v, want %v", err, want)
	}
}

// TestHandle_WaitReportsStatusAndErr confirms the caller's own loop can tell a
// skipped run from an unchanged one from a changed one.
func TestHandle_WaitReportsStatusAndErr(t *testing.T) {
	var r Refresh
	h := r.Begin()
	if h == nil {
		t.Fatal("Begin must succeed")
	}
	r.Finish(UpdateSkipped, nil)
	status, err := h.Wait(context.Background())
	if err != nil {
		t.Fatalf("Wait err = %v, want nil", err)
	}
	if status != UpdateSkipped {
		t.Errorf("Wait status = %v, want skipped", status)
	}
}

// TestHandle_WaitContextCancel confirms a caller can bail out of Wait.
func TestHandle_WaitContextCancel(t *testing.T) {
	var r Refresh
	h := r.Begin()
	defer r.Finish(UpdateUnchanged, nil) // don't leak the slot

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	status, err := h.Wait(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Wait err = %v, want DeadlineExceeded", err)
	}
	if status != UpdateUnknown {
		t.Errorf("Wait status = %v, want unknown", status)
	}
}

// TestHandle_WaitCancelDoesNotFailTheRun confirms a waiter giving up does not
// change the run's outcome: a later waiter still sees what actually happened.
func TestHandle_WaitCancelDoesNotFailTheRun(t *testing.T) {
	var r Refresh
	h := r.Begin()
	if h == nil {
		t.Fatal("Begin must succeed")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if _, err := h.Wait(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Wait err = %v, want DeadlineExceeded", err)
	}

	want := errors.New("upstream is down")
	r.Finish(UpdateUnknown, want)

	status, err := h.Wait(context.Background())
	if !errors.Is(err, want) {
		t.Errorf("second Wait err = %v, want %v", err, want)
	}
	if status != UpdateUnknown {
		t.Errorf("second Wait status = %v, want unknown", status)
	}
}

// TestRefresh_StopWaitsAndPreventsNewRuns confirms Stop is a lifecycle barrier.
func TestRefresh_StopWaitsAndPreventsNewRuns(t *testing.T) {
	var r Refresh
	if r.Begin() == nil {
		t.Fatal("Begin must succeed")
	}
	want := errors.New("persist failure")
	done := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		done <- r.Stop(ctx)
	}()
	time.Sleep(10 * time.Millisecond)
	if r.Begin() != nil {
		t.Fatal("Begin must fail after Stop claims the coordinator")
	}
	select {
	case err := <-done:
		t.Fatalf("Stop returned before refresh finished: %v", err)
	default:
	}
	r.Finish(UpdateChanged, want)
	if err := <-done; !errors.Is(err, want) {
		t.Errorf("Stop err = %v, want %v", err, want)
	}
	if r.Begin() != nil {
		t.Fatal("Begin must remain disabled after Stop")
	}
}

// TestRefresh_StopHonorsTimeout confirms Stop returns its timeout error when
// the in-flight refresh does not finish before the shutdown deadline.
func TestRefresh_StopHonorsTimeout(t *testing.T) {
	var r Refresh
	r.Begin()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if err := r.Stop(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Stop err = %v, want DeadlineExceeded", err)
	}
	r.Finish(UpdateUnchanged, nil)
}

// TestRefresh_RunningIsLockFree is a smoke test that Running does not need the
// mutex (no deadlock under contention). It races Running against Begin/Finish.
func TestRefresh_RunningUnderContention(t *testing.T) {
	var r Refresh
	var stop atomic.Bool
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for !stop.Load() {
			if r.Begin() != nil {
				time.Sleep(time.Microsecond)
				r.Finish(UpdateUnchanged, nil)
			}
		}
	}()
	go func() {
		defer wg.Done()
		for !stop.Load() {
			_ = r.Running()
		}
	}()
	time.Sleep(50 * time.Millisecond)
	stop.Store(true)
	wg.Wait()
}

// TestUpdateStatusString confirms every status has a loggable name.
func TestUpdateStatusString(t *testing.T) {
	want := map[UpdateStatus]string{
		UpdateUnknown:   "unknown",
		UpdateSkipped:   "skipped",
		UpdateUnchanged: "unchanged",
		UpdateChanged:   "changed",
	}
	for status, name := range want {
		if got := status.String(); got != name {
			t.Errorf("UpdateStatus(%d).String() = %q, want %q", status, got, name)
		}
	}
	if got := UpdateStatus(9).String(); got != "UpdateStatus(9)" {
		t.Errorf("unknown status String() = %q", got)
	}
}
