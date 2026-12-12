package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const header = "purpose\tname\talgo\tsalt\tderived\troles\textra\n"

func TestWriteCSVShorterRewrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "credentials.tsv")

	long := [][]string{
		{"login", "alice", "aes", "salt", "derived1", "admin", "extra-a"},
		{"login", "bob", "aes", "salt", "derived2", "triage", "extra-b"},
		{"token", "ci-bot", "plain", "", "derived3", "deploy", ""},
	}
	if err := writeCSV(path, long); err != nil {
		t.Fatalf("first write: %v", err)
	}

	short := [][]string{
		{"token", "ci-bot", "vault://id", "", "", "", ""},
	}
	if err := writeCSV(path, short); err != nil {
		t.Fatalf("second write: %v", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if info.Mode()&0o777 != 0o600 {
		t.Fatalf("mode is %o, want 0600", info.Mode()&0o777)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	want := header + "token\tci-bot\tvault://id\t\t\t\t\n"
	if string(data) != want {
		t.Fatalf("stale tail left behind:\nhave: %q\nwant: %q", string(data), want)
	}
}

func TestWriteCSVFailureKeepsOriginal(t *testing.T) {
	dir := t.TempDir()

	path := filepath.Join(dir, "credentials.tsv")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	if err := writeCSV(path, [][]string{{"login", "alice", "aes", "", "", "", ""}}); err == nil {
		t.Fatal("writeCSV succeeded against a directory target")
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".tmp") {
			t.Fatalf("temp file left behind after failed write: %q", entry.Name())
		}
	}
	if len(entries) != 1 {
		t.Fatalf("expected only the original target, got %d entries", len(entries))
	}
}

func TestGetOrCreateCSVFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "credentials.tsv")

	r, err := getOrCreateCSVFile(path)
	if err != nil {
		t.Fatalf("getOrCreateCSVFile: %v", err)
	}
	defer func() { _ = r.Close() }()

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("file was not created: %v", err)
	}
	if info.Mode()&0o777 != 0o600 {
		t.Fatalf("created file mode is %o, want 0600", info.Mode()&0o777)
	}
	if r.Name() != path {
		t.Fatalf("handle name %q, want %q", r.Name(), path)
	}

	if err := os.WriteFile(path, []byte(header), 0o640); err != nil {
		t.Fatalf("seed: %v", err)
	}
	r2, err := getOrCreateCSVFile(path)
	if err != nil {
		t.Fatalf("getOrCreateCSVFile (existing): %v", err)
	}
	defer func() { _ = r2.Close() }()
	if got := strings.TrimSpace(readAll(r2)); got != strings.TrimSpace(header) {
		t.Fatalf("handle reads %q, want %q", got, header)
	}
}

func readAll(r io.Reader) string {
	b, err := io.ReadAll(r)
	if err != nil {
		return ""
	}
	return string(b)
}
