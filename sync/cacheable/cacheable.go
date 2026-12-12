// Package cacheable defines contracts for lazily refreshed cached values.
//
// A source publishes one snapshot behind an atomic pointer and refreshes it in
// the background. The caller owns three separate questions, and the package
// answers each in exactly one place:
//
//	cur := src.Current()                  // what do I have right now?
//	handle, err := src.Revalidate(ctx)    // make it current, without blocking
//	status, err := handle.Wait(ctx)       // what did that refresh do?
//
// Nothing is logged on the caller's behalf: only package main may log, so every
// outcome is a return value.
package cacheable

import (
	"context"
	"fmt"
	"time"
)

// UpdateStatus is the outcome of one refresh attempt against an upstream
// source. It is the vocabulary every Upstream shares, so a caller can tell
// "nothing to do" from "nothing changed" from "something moved" without the
// library logging anything.
//
// The status describes what happened; the error says whether it failed.
// UpdateUnknown is the only status that accompanies an error, and it is always
// paired with one: either the attempt failed, or the caller stopped waiting and
// the run's outcome is unknown to it.
type UpdateStatus uint8

const (
	// UpdateUnknown means the attempt did not complete, or this caller stopped
	// waiting before it did. It is always paired with a non-nil error.
	UpdateUnknown UpdateStatus = iota
	// UpdateSkipped means nothing was attempted, usually because the source's
	// own freshness window is still open. A nil Handle reports it too.
	UpdateSkipped
	// UpdateUnchanged means a fetch ran and the source did not move.
	UpdateUnchanged
	// UpdateChanged means a fetch ran and the source moved.
	UpdateChanged
)

// String names the status for caller logs.
func (s UpdateStatus) String() string {
	switch s {
	case UpdateUnknown:
		return "unknown"
	case UpdateSkipped:
		return "skipped"
	case UpdateUnchanged:
		return "unchanged"
	case UpdateChanged:
		return "changed"
	default:
		return fmt.Sprintf("UpdateStatus(%d)", uint8(s))
	}
}

// Status describes the currently published snapshot. StaleAt is the next
// time the implementation wants a freshness check; it is not necessarily
// the time at which the value becomes unusable.
type Status struct {
	LoadedAt   time.Time
	StaleAt    time.Time
	Refreshing bool
	HasValue   bool
	LastError  error
}

// Cacheable is a refreshable, atomically published snapshot.
//
// Revalidate checks whether a refresh is due, starts one if so, and returns the
// Handle for the run that is or becomes current: the one it started, or the one
// already in flight. It returns nil only when no refresh is due and none is
// running, and waiting on a nil Handle is a no-op - so a caller needs no branch.
//
// The snapshot itself is read with Current, never from Revalidate: it is always
// the same pointer. Waiting is the caller's choice, and Handle.Wait reports the
// run's outcome. Libraries do not log; the caller decides what a finished
// refresh means.
type Cacheable[T any] interface {
	// Current returns the published snapshot without blocking, and without
	// starting a refresh. It is nil (or empty) until the first successful
	// publish; an empty snapshot may be exactly what the source published.
	Current() *T

	// Due reports whether a refresh is due. It starts nothing.
	Due(ctx context.Context) (due bool, err error)

	// Revalidate starts a refresh when one is due and returns the Handle for
	// the run that is or becomes current, or nil when nothing is due and none
	// is in flight.
	Revalidate(ctx context.Context) (*Handle, error)

	// Clear drops the published snapshot. The next Revalidate republishes it.
	Clear() error
}

// Mutable is the optional manual publication capability.
type Mutable[T any] interface {
	Set(*T) error
	Clear() error
}

// Inspectable is the optional status capability.
type Inspectable interface {
	Status() Status
}

// Tickable is the optional background revalidation lifecycle.
type Tickable interface {
	Start(ctx context.Context, interval time.Duration)
	Stop() error
}

// Initializable puts the cache in a ready state - such as a warm-start from
// disk cache. Implementations should be idempotent.
type Initializable interface {
	// Init brings the source to a usable state from what it already has, if
	// anything. It reports whether a snapshot is available; an available
	// snapshot may be empty, so callers must not infer availability from the
	// value itself.
	Init(ctx context.Context) (loaded bool, err error)
}
