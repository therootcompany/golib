package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestFixupMigrationAppends guards the read-modify-rewrite of the up file:
// re-serializing the whole file in place can leave the previous tail when the
// new content is shorter. The fixup only needs a line at the end.
func TestFixupMigrationAppends(t *testing.T) {
	dir := t.TempDir()
	base := "2026-01-01-001000_demo"
	upPath := filepath.Join(dir, base+".up.sql")
	downPath := filepath.Join(dir, base+".down.sql")

	// No trailing newline: the appended line must not swallow the last one.
	upSeed := "-- demo (up)\nSELECT 1;"
	downSeed := "-- demo (down)\nSELECT 2;\n"
	if err := os.WriteFile(upPath, []byte(upSeed), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(downPath, []byte(downSeed), 0644); err != nil {
		t.Fatal(err)
	}

	up, down, warn, err := fixupMigration(dir, base)
	if err != nil {
		t.Fatalf("fixupMigration: %v", err)
	}
	if warn != nil {
		t.Fatalf("warn: %v", warn)
	}
	if !up || !down {
		t.Fatalf("up=%v down=%v, want both true", up, down)
	}

	upBytes, err := os.ReadFile(upPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(upBytes), upSeed) {
		t.Fatalf("up file lost its original content: %q", string(upBytes))
	}
	if strings.Count(string(upBytes), "INSERT INTO _migrations") != 1 {
		t.Fatalf("up file has %d INSERT lines, want 1: %q",
			strings.Count(string(upBytes), "INSERT INTO _migrations"), string(upBytes))
	}
	if !strings.HasSuffix(string(upBytes), ");\n") {
		t.Fatalf("up file does not end on the marker line: %q", string(upBytes))
	}

	downBytes, err := os.ReadFile(downPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(downBytes), downSeed) {
		t.Fatalf("down file lost its original content: %q", string(downBytes))
	}
	if strings.Count(string(downBytes), "DELETE FROM _migrations") != 1 {
		t.Fatalf("down file has %d DELETE lines, want 1: %q",
			strings.Count(string(downBytes), "DELETE FROM _migrations"), string(downBytes))
	}

	// Idempotent: the second pass finds the markers and writes nothing.
	upAgain, downAgain, warn, err := fixupMigration(dir, base)
	if err != nil {
		t.Fatalf("second fixupMigration: %v", err)
	}
	if warn != nil || upAgain || downAgain {
		t.Fatalf("second pass fixed something it should not: up=%v down=%v warn=%v", upAgain, downAgain, warn)
	}
	if again, err := os.ReadFile(upPath); err != nil {
		t.Fatal(err)
	} else if string(again) != string(upBytes) {
		t.Fatalf("up file changed on the second pass:\nhave %q\nwant %q", string(again), string(upBytes))
	}
}

func TestCreateWritesPairsOrNothing(t *testing.T) {
	dir := t.TempDir()
	state := &State{
		Date:          time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		MigrationsDir: dir,
	}

	if err := create(state, "demo"); err != nil {
		t.Fatalf("create: %v", err)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("expected an up/down pair, got %d files", len(entries))
	}

	up, err := os.ReadFile(filepath.Join(dir, "2026-01-01-001000_demo.up.sql"))
	if err != nil {
		t.Fatal(err)
	}
	down, err := os.ReadFile(filepath.Join(dir, "2026-01-01-001000_demo.down.sql"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(up), "INSERT INTO _migrations") {
		t.Fatalf("up file is missing its marker: %q", string(up))
	}
	if !strings.Contains(string(down), "DELETE FROM _migrations") {
		t.Fatalf("down file is missing its marker: %q", string(down))
	}

	// The pair must share one id, otherwise the down migration cannot undo
	// the up migration.
	upID := strings.Split(strings.Split(string(up), "VALUES ('2026-01-01-001000_demo', '")[1], "'")[0]
	downID := strings.Split(strings.Split(string(down), "WHERE id = '")[1], "'")[0]
	if upID != downID {
		t.Fatalf("pair ids differ: up %q, down %q", upID, downID)
	}

	if err := create(state, "demo"); err == nil {
		t.Fatal("create accepted a duplicate description")
	}
}
