package csvdb

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/therootcompany/golib/database/rowsync"
)

// Store is the append-only CSV/TSV store: the file is a version log
// and the current state its fold — last row per key wins, tombstones
// (DeletedAt) drop keys, and re-appending a key untrashes it.
// Root must be non-nil; Name is the file within the root directory.
type Store[T any] struct {
	Root      *os.Root
	Name      string
	Format    string
	Gate      *WriteGate
	Normalize func([]T)
	Key       func(T) string
	DeletedAt func(T) (bool, time.Time)
}

var _ rowsync.Fetcher[struct{}] = (*Store[struct{}])(nil)
var _ rowsync.Updater[struct{}] = (*Store[struct{}])(nil)

// Init validates the root and file name.
func (s *Store[T]) Init(_ context.Context) ([]rowsync.Message, error) {
	if s == nil || s.Root == nil || strings.TrimSpace(s.Name) == "" {
		return nil, errors.New("root and name are required")
	}
	return []rowsync.Message{{String: s.Name, Type: "debug"}}, nil
}

// Fetch returns the current state: the log folded — last row per key
// wins, tombstones (DeletedAt) drop their keys — sorted by key for
// determinism. Without a Key, all rows win, returned as-is.
// Missing files return empty state.
func (s *Store[T]) Fetch(ctx context.Context) ([]T, error) {
	if s == nil || s.Root == nil || strings.TrimSpace(s.Name) == "" {
		return nil, errors.New("root and name are required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rows, err := fetchRows[T](s.Root, s.Name, resolveFormat(s.Name, s.Format))
	if err != nil {
		return nil, err
	}
	if s.Normalize != nil {
		s.Normalize(rows)
	}
	if s.Key == nil {
		return rows, nil // no Key: all rows win
	}
	return foldRows(rows, s.Key, s.DeletedAt), nil
}

// FetchLog returns the raw version log: every row in the file,
// including superseded versions and tombstones.
func (s *Store[T]) FetchLog(ctx context.Context) ([]T, error) {
	if s == nil || s.Root == nil || strings.TrimSpace(s.Name) == "" {
		return nil, errors.New("root and name are required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rows, err := fetchRows[T](s.Root, s.Name, resolveFormat(s.Name, s.Format))
	if err != nil {
		return nil, err
	}
	if s.Normalize != nil {
		s.Normalize(rows)
	}
	return rows, nil
}

// Fold collapses rows into current state: later rows win per key
// (file order is version order); isDeleted, when non-nil, marks a
// tombstone whose key is dropped.
func Fold[T any](rows []T, key func(T) string, isDeleted func(T) bool) map[string]T {
	out := make(map[string]T, len(rows))
	for _, row := range rows {
		k := key(row)
		if isDeleted != nil && isDeleted(row) {
			delete(out, k)
			continue
		}
		out[k] = row
	}
	return out
}

// foldRows collapses a version log into current state — the same
// semantics as Fold — sorted by key for determinism.
func foldRows[T any](rows []T, key func(T) string, deletedAt func(T) (bool, time.Time)) []T {
	return orderedState(foldState(rows, key, deletedAt))
}

// foldState collapses a version log into a key → row state map.
func foldState[T any](rows []T, key func(T) string, deletedAt func(T) (bool, time.Time)) map[string]T {
	var isDeleted func(T) bool
	if deletedAt != nil {
		isDeleted = func(row T) bool {
			deleted, _ := deletedAt(row)
			return deleted
		}
	}
	return Fold(rows, key, isDeleted)
}

// orderedState returns a state map's rows sorted by key.
func orderedState[T any](state map[string]T) []T {
	keys := make([]string, 0, len(state))
	for k := range state {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]T, 0, len(keys))
	for _, k := range keys {
		out = append(out, state[k])
	}
	return out
}

// Append appends rows to the log without rewriting the file. Unlike
// Update it bypasses the plan: duplicate keys are versions, not
// errors. A header mismatch returns ErrHeaderMismatch — a raw append
// has no final state to fall back to.
func (s *Store[T]) Append(ctx context.Context, rows []T) error {
	if s == nil || s.Root == nil || strings.TrimSpace(s.Name) == "" {
		return errors.New("root and name are required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(rows) == 0 {
		return nil
	}
	gate := s.Gate
	if gate == nil {
		gate = DefaultGate
	}
	if err := gate.acquire(ctx); err != nil {
		return err
	}
	defer gate.release()
	added := append([]T(nil), rows...)
	if s.Normalize != nil {
		s.Normalize(added)
	}
	return appendRows[T](s.Root, s.Name, resolveFormat(s.Name, s.Format), added)
}

// Update appends every action's After row: inserts as rows, updates as
// versions, deletes as tombstones. A plan with no actions leaves the
// file untouched. A delete without an After row errors — the plan
// lacks a rowsync.Planner.Tombstone function.
func (s *Store[T]) Update(ctx context.Context, plan rowsync.Plan[T]) error {
	if s == nil || s.Root == nil || strings.TrimSpace(s.Name) == "" {
		return errors.New("root and name are required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(plan.Actions) == 0 {
		return nil
	}
	gate := s.Gate
	if gate == nil {
		gate = DefaultGate
	}
	if err := gate.acquire(ctx); err != nil {
		return err
	}
	defer gate.release()
	rows := make([]T, 0, len(plan.Actions))
	for _, action := range plan.Actions {
		if action.After == nil {
			return fmt.Errorf("csvdb: action for %q has no after row (deletes need a rowsync.Planner.Tombstone function)", action.Key)
		}
		rows = append(rows, *action.After)
	}
	if s.Normalize != nil {
		s.Normalize(rows)
	}
	return appendRows[T](s.Root, s.Name, resolveFormat(s.Name, s.Format), rows)
}

// WriteAll replaces the file with rows, unconditionally. Use it for
// full-state writes that are not driven by a plan (split files, fetched
// config snapshots).
func (s *Store[T]) WriteAll(ctx context.Context, rows []T) error {
	if s == nil || s.Root == nil || strings.TrimSpace(s.Name) == "" {
		return errors.New("root and name are required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	gate := s.Gate
	if gate == nil {
		gate = DefaultGate
	}
	if err := gate.acquire(ctx); err != nil {
		return err
	}
	defer gate.release()
	current := append([]T(nil), rows...)
	if s.Normalize != nil {
		s.Normalize(current)
	}
	return replaceRows[T](s.Root, s.Name, resolveFormat(s.Name, s.Format), current)
}

// Vacuum makes the file the current state — Store's one rewrite: it
// compacts the log, applying any plans to the live fold (not Plan.Final)
// in the same write, so rows appended after a plan was built survive for
// keys the plan does not touch. Without a Key, a no-op.
func (s *Store[T]) Vacuum(ctx context.Context, plans ...rowsync.Plan[T]) error {
	if s == nil || s.Root == nil || strings.TrimSpace(s.Name) == "" {
		return errors.New("root and name are required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.Key == nil {
		return nil // no Key: nothing to fold — no-op
	}
	gate := s.Gate
	if gate == nil {
		gate = DefaultGate
	}
	if err := gate.acquire(ctx); err != nil {
		return err
	}
	defer gate.release()
	rows, err := fetchRows[T](s.Root, s.Name, resolveFormat(s.Name, s.Format))
	if err != nil {
		return err
	}
	if s.Normalize != nil {
		s.Normalize(rows)
	}
	state := foldState(rows, s.Key, s.DeletedAt)
	for _, plan := range plans {
		for _, action := range plan.Actions {
			switch {
			case action.Kind == rowsync.DeleteAction:
				delete(state, action.Key)
			case action.After != nil:
				if s.DeletedAt != nil {
					if deleted, _ := s.DeletedAt(*action.After); deleted {
						delete(state, action.Key)
						continue
					}
				}
				state[action.Key] = *action.After
			default:
				return fmt.Errorf("csvdb: vacuum: action for %q has no after row", action.Key)
			}
		}
	}
	return replaceRows[T](s.Root, s.Name, resolveFormat(s.Name, s.Format), orderedState(state))
}
