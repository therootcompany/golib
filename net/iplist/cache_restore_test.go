package iplist

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestRestoreCacheKeepsOriginalOnFailure: a failed restore leaves the target
// untouched and orphans no temp file.
func TestRestoreCacheKeepsOriginalOnFailure(t *testing.T) {
	dir := t.TempDir()

	// A directory at the target path makes the final rename fail.
	path := filepath.Join(dir, "source.tsv")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}

	if err := restoreCache(path, []byte("192.0.2.1\n")); err == nil {
		t.Fatal("restoreCache succeeded against a directory target")
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".tmp") {
			t.Fatalf("temp file orphaned after a failed restore: %q", entry.Name())
		}
	}
	if len(entries) != 1 {
		t.Fatalf("expected only the original target, got %d entries", len(entries))
	}
}

// TestRefreshRestoresLastGoodBody: an unparseable refresh restores the last
// good body and drops the bad sidecar.
func TestRefreshRestoresLastGoodBody(t *testing.T) {
	good := "192.0.2.1\n192.0.2.2\n"
	bad := "192.0.2.1,\"unclosed" + strings.Repeat("x", 120) + "\n"
	bodies := []string{good, bad}

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		i := int(hits.Load())
		if i >= len(bodies) {
			i = len(bodies) - 1
		}
		hits.Add(1)
		_, _ = w.Write([]byte(bodies[i]))
	}))
	defer srv.Close()

	cacheDir := t.TempDir()
	source, err := NewIPList(t.Context(), IPListConfig{Source: srv.URL, CacheDir: cacheDir})
	if err != nil {
		t.Fatalf("NewIPList: %v", err)
	}
	defer source.Stop()

	cachePath, err := onlyCacheBody(cacheDir)
	if err != nil {
		t.Fatal(err)
	}

	// Age the body beyond httpcache's MaxAge so the refresh hits the wire.
	old := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(cachePath, old, old); err != nil {
		t.Fatalf("age cache file: %v", err)
	}

	if err := source.update(t.Context()); err == nil {
		t.Fatal("refresh with an unparseable body unexpectedly succeeded")
	}
	if got := hits.Load(); got != 2 {
		t.Fatalf("expected two fetches, got %d", got)
	}

	have, err := os.ReadFile(cachePath)
	if err != nil {
		t.Fatalf("read cache after restore: %v", err)
	}
	if string(have) != good {
		t.Fatalf("restored body is not byte-exact:\nhave %q\nwant %q", string(have), good)
	}

	// The cache body must never be readable beyond its owner.
	info, err := os.Stat(cachePath)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		t.Fatalf("restored cache file readable beyond owner: %v", perm)
	}

	names, err := cacheNames(cacheDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		if strings.HasSuffix(name, ".tmp") {
			t.Fatalf("temp file orphaned after restore: %q", name)
		}
		if strings.HasSuffix(name, ".meta") {
			t.Fatalf("sidecar for the bad etag survived the restore: %q", name)
		}
	}
	if len(names) != 1 {
		t.Fatalf("expected only the restored body, got %v", names)
	}
}

func cacheNames(cacheDir string) ([]string, error) {
	entries, err := os.ReadDir(filepath.Join(cacheDir, "ip-sources"))
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names, nil
}

func onlyCacheBody(cacheDir string) (string, error) {
	names, err := cacheNames(cacheDir)
	if err != nil {
		return "", err
	}
	for _, name := range names {
		if !strings.HasSuffix(name, ".meta") {
			return filepath.Join(cacheDir, "ip-sources", name), nil
		}
	}
	return "", os.ErrNotExist
}
