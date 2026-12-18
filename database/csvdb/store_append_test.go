package csvdb

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/therootcompany/golib/database/rowsync"
)

func TestStoreUpdateAppendsPreservesPrefix(t *testing.T) {
	store, dir, ctx := newFoldStore(t)
	if err := store.WriteAll(ctx, []foldRow{{Key: "a", Val: "1"}}); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(dir + "/log.csv")
	added := foldRow{Key: "b", Val: "1"}
	plan := rowsync.Plan[foldRow]{
		Mode:    rowsync.UpdateMode,
		Final:   []foldRow{{Key: "a", Val: "1"}, added},
		Actions: []rowsync.Action[foldRow]{{Kind: rowsync.InsertAction, Key: "b", After: &added}},
	}
	if err := store.Update(ctx, plan); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(dir + "/log.csv")
	if string(after[:len(before)]) != string(before) {
		t.Fatal("append changed existing bytes")
	}
	state, err := store.Fetch(ctx)
	if err != nil || len(state) != 2 {
		t.Fatalf("state = %+v, err = %v", state, err)
	}
}

func TestStoreAppendHeaderMismatchErrors(t *testing.T) {
	store, dir, ctx := newFoldStore(t)
	// Schema drift: a file whose header the encoder doesn't match.
	if err := os.WriteFile(dir+"/log.csv", []byte("other,column\nvalue\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := store.Append(ctx, []foldRow{{Key: "a", Val: "1"}})
	if !errors.Is(err, ErrHeaderMismatch) {
		t.Fatalf("err = %v, want ErrHeaderMismatch", err)
	}
	data, err := os.ReadFile(dir + "/log.csv")
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "other,column\nvalue\n" {
		t.Fatalf("mismatched append modified the file:\n%s", data)
	}
}

func TestStoreDeleteWithoutAfterErrors(t *testing.T) {
	store, _, ctx := newFoldStore(t)
	if err := store.WriteAll(ctx, []foldRow{{Key: "a", Val: "1"}}); err != nil {
		t.Fatal(err)
	}
	row := foldRow{Key: "a", Val: "1"}
	plan := rowsync.Plan[foldRow]{
		Actions: []rowsync.Action[foldRow]{{Kind: rowsync.DeleteAction, Key: "a", Before: &row}},
	}
	if err := store.Update(ctx, plan); err == nil {
		t.Fatal("Update accepted a delete without an after row")
	}
	log, err := store.FetchLog(ctx)
	if err != nil || len(log) != 1 {
		t.Fatalf("failed Update modified the log: %+v, err = %v", log, err)
	}
}

func TestStoreVacuumFailedWritePreservesPreviousFile(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root; permission bits do not apply")
	}
	store, dir, ctx := newFoldStore(t)
	if err := store.WriteAll(ctx, []foldRow{{Key: "a", Val: "1"}}); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0555); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(dir, 0755) }()
	if err := store.Vacuum(ctx); err == nil {
		t.Fatal("Vacuum succeeded on a read-only directory")
	}
	state, err := store.Fetch(ctx)
	if err != nil || len(state) != 1 || state[0].Key != "a" {
		t.Fatalf("previous file not preserved: %+v, err = %v", state, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "log.csv" {
		t.Fatalf("leftover temp files: %v", entries)
	}
}

func TestStoreUpdateZeroActionNoop(t *testing.T) {
	store, dir, ctx := newFoldStore(t)
	if err := store.WriteAll(ctx, []foldRow{{Key: "a", Val: "1"}}); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(dir + "/log.csv")
	if err != nil {
		t.Fatal(err)
	}
	statBefore, err := os.Stat(dir + "/log.csv")
	if err != nil {
		t.Fatal(err)
	}
	plan := rowsync.Plan[foldRow]{Mode: rowsync.UpdateMode, Final: []foldRow{{Key: "a", Val: "1"}}}
	if err := store.Update(ctx, plan); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(dir + "/log.csv")
	if err != nil {
		t.Fatal(err)
	}
	statAfter, err := os.Stat(dir + "/log.csv")
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) || !statBefore.ModTime().Equal(statAfter.ModTime()) {
		t.Fatal("zero-action plan rewrote the file")
	}
}

func TestStoreAppendEmptyNoop(t *testing.T) {
	store, dir, ctx := newFoldStore(t)
	if err := store.Append(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if err := store.Append(ctx, []foldRow{}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir + "/log.csv"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("empty append created a file: %v", err)
	}
}

func TestStoreAppendNormalize(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	store := &Store[testRuleRow]{
		Root:   root,
		Name:   "rules.tsv",
		Format: "tsv",
		Normalize: func(rows []testRuleRow) {
			for i := range rows {
				rows[i].Email = strings.ToLower(rows[i].Email)
			}
		},
	}
	ctx := context.Background()
	if err := store.Append(ctx, []testRuleRow{{Email: "MiXeD@Example.Test"}}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(dir + "/rules.tsv")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "mixed@example.test") {
		t.Fatalf("raw file not normalized:\n%s", data)
	}
}
