package csvdb

import (
	"context"
	"errors"
	"os"
	"strings"

	"github.com/therootcompany/golib/database/rowsync"
)

// Store is a generic TSV/CSV file storage adapter backed by an os.Root.
// Root must be non-nil; Name is the file within the root directory.
type Store[T any] struct {
	Root      *os.Root
	Name      string
	Format    string
	Gate      *WriteGate
	Normalize func([]T)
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

// Fetch reads the existing file. Missing files return empty state.
func (s *Store[T]) Fetch(_ context.Context) ([]T, error) {
	if s == nil || s.Root == nil || strings.TrimSpace(s.Name) == "" {
		return nil, errors.New("root and name are required")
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

// Update applies a plan to the file. It serializes Plan.Final, never raw
// source rows: UpdateMode plans keep destination-only rows, SyncMode plans
// drop them. A plan with no actions leaves the file untouched. Insert-only
// plans append without rewriting the existing snapshot; any update or delete
// takes the atomic replacement path. The previous file survives encoding or
// rename failures (temp file + rename, no fsync).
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

	// Insert-only plans can append without rewriting the existing snapshot.
	// If the existing file's header doesn't match the encoder's header (e.g.
	// the file was manually created from a template with different columns),
	// fall through to the atomic replacement path so the whole file is
	// rewritten with a consistent header.
	inserts := make([]T, 0, len(plan.Actions))
	for _, action := range plan.Actions {
		if action.Kind != rowsync.InsertAction {
			break
		}
		inserts = append(inserts, *action.After)
	}
	if len(inserts) == len(plan.Actions) {
		added := append([]T(nil), inserts...)
		if s.Normalize != nil {
			s.Normalize(added)
		}
		if err := appendRows[T](s.Root, s.Name, resolveFormat(s.Name, s.Format), added); err == nil {
			return nil
		}
		// Header mismatch or read error — fall through to full rewrite.
	}
	if plan.Final == nil {
		return errors.New("plan final state is required for update or delete actions")
	}
	final := append([]T(nil), plan.Final...)
	if s.Normalize != nil {
		s.Normalize(final)
	}
	return replaceRows[T](s.Root, s.Name, resolveFormat(s.Name, s.Format), final)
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
