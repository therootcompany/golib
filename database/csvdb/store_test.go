package csvdb

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/therootcompany/golib/database/csvx"
	"github.com/therootcompany/golib/database/rowsync"
)

// foldRow is the store test row: a key, a value, and a tombstone
// marker the DeletedAt hook reads.
type foldRow struct {
	Key  string `json:"key"`
	Val  string `json:"val"`
	Dead bool   `json:"dead"`
}

func foldKey(r foldRow) string { return r.Key }

func foldDead(r foldRow) bool { return r.Dead }

func foldDeletedAt(r foldRow) (bool, time.Time) { return r.Dead, time.Now() }

func newFoldStore(t *testing.T) (*Store[foldRow], string, context.Context) {
	t.Helper()
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	store := &Store[foldRow]{
		Root:      root,
		Name:      "log.csv",
		Format:    "csv",
		Key:       foldKey,
		DeletedAt: foldDeletedAt,
	}
	return store, dir, context.Background()
}

func TestStoreRoundtrip(t *testing.T) {
	store, _, ctx := newFoldStore(t)
	if _, err := store.Init(ctx); err != nil {
		t.Fatal(err)
	}
	rows := []foldRow{{Key: "a", Val: "1"}, {Key: "b", Val: "2"}}
	if err := store.WriteAll(ctx, rows); err != nil {
		t.Fatal(err)
	}
	got, err := store.Fetch(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Key != "a" || got[1].Key != "b" {
		t.Fatalf("got %+v, want a then b", got)
	}
}

func TestStoreNormalizeHook(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	f := &Store[identityRow]{
		Root:   root,
		Name:   "identities.tsv",
		Format: "tsv",
		Key:    func(r identityRow) string { return r.Email.String },
		Normalize: func(rows []identityRow) {
			for i := range rows {
				if rows[i].Email.Valid {
					rows[i].Email.String = csvx.NormalizeEmail(rows[i].Email.String)
				}
				if rows[i].Phone.Valid {
					rows[i].Phone.String = csvx.NormalizePhone(rows[i].Phone.String)
				}
			}
		},
	}
	ctx := context.Background()
	rows := []identityRow{{
		Email: csvx.Text{String: " USER@Example.COM ", Valid: true},
		Phone: csvx.Text{String: "+1 (415) 555-0123", Valid: true},
	}}
	if err := f.WriteAll(ctx, rows); err != nil {
		t.Fatal(err)
	}
	got, err := f.Fetch(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Email.String != "user@example.com" || got[0].Phone.String != "(415) 555-0123" {
		t.Fatalf("contacts = %#v", got)
	}
}

func TestStoreFetchSkipsComments(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	content := "# beginner note\nkey\tval\tdead\nuser@example.com\t1\tfalse\n"
	if err := root.WriteFile("comments.tsv", []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	f := &Store[foldRow]{Root: root, Name: "comments.tsv", Format: "tsv", Key: foldKey}
	got, err := f.Fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Key != "user@example.com" {
		t.Fatalf("got %#v, want one parsed row", got)
	}
}

func TestStoreFetchMissing(t *testing.T) {
	store, _, ctx := newFoldStore(t)
	state, err := store.Fetch(ctx)
	if err != nil || len(state) != 0 {
		t.Fatalf("state = %+v, err = %v", state, err)
	}
}

func TestStoreAtomicWrite(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	f := &Store[testRuleRow]{Root: root, Name: "test.tsv", Format: "tsv"}
	ctx := context.Background()
	if _, err := f.Init(ctx); err != nil {
		t.Fatal(err)
	}
	rows := []testRuleRow{{Email: "x@example.com"}}
	for range 5 {
		if err := f.WriteAll(ctx, rows); err != nil {
			t.Fatal(err)
		}
	}
	info, err := root.Stat("test.tsv")
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() == 0 {
		t.Fatal("file is empty after writes")
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("expected 1 file in dir, got %d (temp files not cleaned up?)", len(entries))
	}
}

func TestStoreAppendVersionsRoundTrip(t *testing.T) {
	store, _, ctx := newFoldStore(t)

	// Duplicate keys are versions, not errors: Append bypasses the
	// plan, Fetch folds, FetchLog shows the raw log.
	if err := store.Append(ctx, []foldRow{{Key: "a", Val: "1"}, {Key: "b", Val: "2"}}); err != nil {
		t.Fatal(err)
	}
	if err := store.Append(ctx, []foldRow{{Key: "a", Val: "3"}}); err != nil {
		t.Fatal(err)
	}
	log, err := store.FetchLog(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(log) != 3 {
		t.Fatalf("log = %d rows, want 3 (raw versions)", len(log))
	}
	state, err := store.Fetch(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(state) != 2 || state[0].Key != "a" || state[0].Val != "3" || state[1].Val != "2" {
		t.Fatalf("state = %+v", state)
	}
}

func TestStoreFetchFoldsSortedByKey(t *testing.T) {
	store, _, ctx := newFoldStore(t)
	if err := store.Append(ctx, []foldRow{{Key: "b", Val: "1"}, {Key: "a", Val: "1"}, {Key: "a", Val: "2"}}); err != nil {
		t.Fatal(err)
	}
	state, err := store.Fetch(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(state) != 2 || state[0].Key != "a" || state[0].Val != "2" || state[1].Key != "b" {
		t.Fatalf("state = %+v, want a then b, sorted", state)
	}
}

func TestStoreKeyless(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	store := &Store[foldRow]{Root: root, Name: "log.csv", Format: "csv"}
	ctx := context.Background()
	// Without a Key all rows win: duplicates survive, in file order.
	if err := store.Append(ctx, []foldRow{{Key: "a", Val: "1"}, {Key: "a", Val: "2"}}); err != nil {
		t.Fatal(err)
	}
	rows, err := store.Fetch(ctx)
	if err != nil || len(rows) != 2 || rows[0].Val != "1" || rows[1].Val != "2" {
		t.Fatalf("rows = %+v, err = %v — want both versions in order", rows, err)
	}
	// Vacuum is a no-op without a Key: the file is left alone.
	before, err := os.ReadFile(dir + "/log.csv")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Vacuum(ctx); err != nil {
		t.Fatalf("keyless Vacuum: %v", err)
	}
	after, err := os.ReadFile(dir + "/log.csv")
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("keyless Vacuum modified the file")
	}
	// FetchLog needs no key — the raw log is always readable.
	log, err := store.FetchLog(ctx)
	if err != nil || len(log) != 2 {
		t.Fatalf("log = %+v, err = %v", log, err)
	}
}

func TestStoreUpdateAppendsPlan(t *testing.T) {
	store, _, ctx := newFoldStore(t)
	seed := []foldRow{{Key: "a", Val: "1"}, {Key: "c", Val: "1"}}
	if err := store.WriteAll(ctx, seed); err != nil {
		t.Fatal(err)
	}
	updated := foldRow{Key: "a", Val: "2"}
	tomb := foldRow{Key: "c", Val: "1", Dead: true}
	plan := rowsync.Plan[foldRow]{
		Mode:  rowsync.SyncMode,
		Final: []foldRow{{Key: "a", Val: "2"}},
		Actions: []rowsync.Action[foldRow]{
			{Kind: rowsync.UpdateAction, Key: "a", Before: &seed[0], After: &updated},
			{Kind: rowsync.DeleteAction, Key: "c", Before: &seed[1], After: &tomb},
		},
	}
	if err := store.Update(ctx, plan); err != nil {
		t.Fatal(err)
	}
	state, err := store.Fetch(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(state) != 1 || state[0].Key != "a" || state[0].Val != "2" {
		t.Fatalf("state = %+v, want only a=2 (c tombstoned)", state)
	}
	log, err := store.FetchLog(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(log) != 4 {
		t.Fatalf("log = %d rows, want 4 (seed + appended actions)", len(log))
	}
	// The rewrite never happened: the original seed rows are still in
	// the log, in front of the appended ones.
	if log[0].Key != "a" || log[0].Val != "1" || log[1].Key != "c" {
		t.Fatalf("log lost the seed: %+v", log[:2])
	}
}

func TestStoreTombstoneDropAndUntrash(t *testing.T) {
	store, _, ctx := newFoldStore(t)
	if err := store.Append(ctx, []foldRow{{Key: "a", Val: "1"}, {Key: "b", Val: "1"}}); err != nil {
		t.Fatal(err)
	}
	if err := store.Append(ctx, []foldRow{{Key: "a", Dead: true}}); err != nil {
		t.Fatal(err)
	}
	state, err := store.Fetch(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(state) != 1 || state[0].Key != "b" {
		t.Fatalf("state = %+v, want only b (a tombstoned)", state)
	}
	// Re-appending a without the marker untrashes the key.
	if err := store.Append(ctx, []foldRow{{Key: "a", Val: "reborn"}}); err != nil {
		t.Fatal(err)
	}
	state, err = store.Fetch(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(state) != 2 || state[0].Val != "reborn" || state[1].Key != "b" {
		t.Fatalf("state = %+v, want a=reborn then b", state)
	}
}

func TestStoreVacuumCompacts(t *testing.T) {
	store, _, ctx := newFoldStore(t)
	if err := store.Append(ctx, []foldRow{{Key: "a", Val: "1"}, {Key: "b", Val: "1"}}); err != nil {
		t.Fatal(err)
	}
	if err := store.Append(ctx, []foldRow{{Key: "a", Val: "2"}, {Key: "a", Dead: true}}); err != nil {
		t.Fatal(err)
	}
	if err := store.Vacuum(ctx); err != nil {
		t.Fatal(err)
	}
	log, err := store.FetchLog(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(log) != 1 || log[0].Key != "b" {
		t.Fatalf("log = %+v, want only b (a tombstoned, versions compacted)", log)
	}
	state, err := store.Fetch(ctx)
	if err != nil || len(state) != 1 || state[0].Key != "b" {
		t.Fatalf("state = %+v, err = %v", state, err)
	}
}

func TestStoreWriteAllReplaces(t *testing.T) {
	store, _, ctx := newFoldStore(t)
	if err := store.Append(ctx, []foldRow{{Key: "a", Val: "1"}, {Key: "b", Val: "1"}}); err != nil {
		t.Fatal(err)
	}
	if err := store.WriteAll(ctx, []foldRow{{Key: "c", Val: "1"}}); err != nil {
		t.Fatal(err)
	}
	log, err := store.FetchLog(ctx)
	if err != nil || len(log) != 1 || log[0].Key != "c" {
		t.Fatalf("log = %+v, err = %v", log, err)
	}
}

func TestStoreVacuumWithPlanAppliesOnce(t *testing.T) {
	store, _, ctx := newFoldStore(t)
	// Seed a log with versions and a doomed key.
	if err := store.Append(ctx, []foldRow{{Key: "a", Val: "1"}, {Key: "b", Val: "1"}, {Key: "a", Val: "2"}}); err != nil {
		t.Fatal(err)
	}
	updated := foldRow{Key: "b", Val: "2"}
	inserted := foldRow{Key: "c", Val: "1"}
	plan := rowsync.Plan[foldRow]{
		Mode:  rowsync.SyncMode,
		Final: []foldRow{{Key: "b", Val: "2"}, inserted},
		Actions: []rowsync.Action[foldRow]{
			{Kind: rowsync.UpdateAction, Key: "b", Before: &foldRow{Key: "b", Val: "1"}, After: &updated},
			{Kind: rowsync.DeleteAction, Key: "a"},
			{Kind: rowsync.InsertAction, Key: "c", After: &inserted},
		},
	}
	// One write: the plan applies and the file compacts in the same
	// step — the final log is exactly the post-state, no intermediate
	// versions remain.
	if err := store.Vacuum(ctx, plan); err != nil {
		t.Fatal(err)
	}
	log, err := store.FetchLog(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(log) != 2 || log[0].Key != "b" || log[0].Val != "2" || log[1].Key != "c" {
		t.Fatalf("log = %+v, want compacted post-state [b=2, c]", log)
	}
}

func TestStoreVacuumWithPlanKeepsNewerRows(t *testing.T) {
	store, _, ctx := newFoldStore(t)
	if err := store.Append(ctx, []foldRow{{Key: "a", Val: "1"}, {Key: "b", Val: "1"}}); err != nil {
		t.Fatal(err)
	}
	// Plan built against the state [a, b]: update a.
	updated := foldRow{Key: "a", Val: "2"}
	plan := rowsync.Plan[foldRow]{
		Mode:    rowsync.UpdateMode,
		Final:   []foldRow{{Key: "a", Val: "2"}, {Key: "b", Val: "1"}},
		Actions: []rowsync.Action[foldRow]{{Kind: rowsync.UpdateAction, Key: "a", After: &updated}},
	}
	// A newer append lands after the plan was built, for keys the plan
	// does not touch: applying actions to the live fold keeps it.
	if err := store.Append(ctx, []foldRow{{Key: "d", Val: "1"}}); err != nil {
		t.Fatal(err)
	}
	if err := store.Vacuum(ctx, plan); err != nil {
		t.Fatal(err)
	}
	log, err := store.FetchLog(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(log) != 3 || log[0].Key != "a" || log[0].Val != "2" || log[1].Key != "b" || log[2].Key != "d" {
		t.Fatalf("log = %+v, want [a=2, b, d] (newer append kept)", log)
	}
}

func TestFoldLastRowWins(t *testing.T) {
	rows := []foldRow{
		{Key: "a", Val: "first"},
		{Key: "b", Val: "bee"},
		{Key: "a", Val: "second"},
	}
	got := Fold(rows, foldKey, nil)
	if len(got) != 2 {
		t.Fatalf("len = %d, want 2", len(got))
	}
	if got["a"].Val != "second" {
		t.Errorf("a = %q, want %q", got["a"].Val, "second")
	}
	if got["b"].Val != "bee" {
		t.Errorf("b = %q, want %q", got["b"].Val, "bee")
	}
}

func TestFoldTombstones(t *testing.T) {
	rows := []foldRow{
		{Key: "a", Val: "first"},
		{Key: "b", Val: "bee"},
		{Key: "a", Dead: true},
	}
	got := Fold(rows, foldKey, foldDead)
	if len(got) != 1 {
		t.Fatalf("len = %d, want 1 (a tombstoned)", len(got))
	}
	if _, ok := got["a"]; ok {
		t.Error("tombstoned key a survived the fold")
	}
	if got["b"].Val != "bee" {
		t.Errorf("b = %q, want %q", got["b"].Val, "bee")
	}
}

func TestFoldReinsertAfterTombstone(t *testing.T) {
	rows := []foldRow{
		{Key: "a", Val: "first"},
		{Key: "a", Dead: true},
		{Key: "a", Val: "reborn"},
	}
	got := Fold(rows, foldKey, foldDead)
	if len(got) != 1 || got["a"].Val != "reborn" {
		t.Fatalf("got %+v, want a=reborn", got)
	}
}

func TestFoldTombstoneForAbsentKey(t *testing.T) {
	rows := []foldRow{{Key: "gone", Dead: true}}
	got := Fold(rows, foldKey, foldDead)
	if len(got) != 0 {
		t.Fatalf("len = %d, want 0", len(got))
	}
}

func TestFoldEmpty(t *testing.T) {
	got := Fold(nil, foldKey, foldDead)
	if len(got) != 0 {
		t.Fatalf("len = %d, want 0", len(got))
	}
}
