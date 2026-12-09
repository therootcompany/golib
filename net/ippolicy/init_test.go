package ippolicy

import (
	"context"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/therootcompany/golib/net/gitshallow"
)

// newTestRepo builds a shallow clone of a local bare repo holding one table
// file, and returns the IPPrefixSet pointed at it.
func newTestRepo(t *testing.T, entries string) (*IPPrefixSet, *gitshallow.Repo, string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	root := t.TempDir()
	upstream := filepath.Join(root, "upstream.git")
	clone := filepath.Join(root, "clone")

	git := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=test", "GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=test", "GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}

	if err := os.MkdirAll(upstream, 0o755); err != nil {
		t.Fatal(err)
	}
	git(upstream, "init", "--bare", "--initial-branch=main")
	work := filepath.Join(root, "work")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	git(work, "init", "--initial-branch=main")
	git(work, "remote", "add", "origin", upstream)
	if err := os.WriteFile(filepath.Join(work, "blocklist.txt"), []byte(entries), 0o600); err != nil {
		t.Fatal(err)
	}
	git(work, "add", "blocklist.txt")
	git(work, "commit", "-m", "v1")
	git(work, "push", "-u", "origin", "main")

	repo := gitshallow.New(upstream, clone, 1, "main")
	if _, err := repo.Update(context.Background()); err != nil {
		t.Fatalf("seed clone: %v", err)
	}
	return &IPPrefixSet{
		repo:  repo,
		files: []string{"blocklist.txt"},
	}, repo, work
}

// TestIPPrefixSet_InitServesCacheWithoutNetwork is the regression test for the
// 20s-startup investigation: a caller that warms before fetching must get the
// tables from the last successful fetch, not an empty cohort.
//
// Init reads only the files; there is no network to block on, which is the
// point. A subsequent Revalidate is what fails when the remote is unreachable,
// and Current still holds what Init loaded.
func TestIPPrefixSet_InitServesCacheWithoutNetwork(t *testing.T) {
	ps, _, _ := newTestRepo(t, "192.0.2.0/24\n")

	loaded, err := ps.Init(context.Background())
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	if !loaded {
		t.Fatal("the on-disk tables should report a loaded snapshot")
	}
	if !ps.Contains(netip.MustParseAddr("192.0.2.5")) {
		t.Errorf("cached entry missing: size %d", ps.Current().Size())
	}
}

// TestIPPrefixSet_InitNoCacheFailsOpen documents the accepted tradeoff: no
// tables on disk means an empty cohort and a false report, not an error.
func TestIPPrefixSet_InitNoCacheFailsOpen(t *testing.T) {
	ps, _, _ := newTestRepo(t, "192.0.2.0/24\n")

	// A path with no clone at all.
	ps.repo = gitshallow.New("http://127.0.0.1:1/nope.git", t.TempDir(), 1, "main")

	loaded, err := ps.Init(context.Background())
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	if loaded {
		t.Error("no tables on disk must not report loaded")
	}
	if ps.Current() != nil && ps.Current().Size() != 0 {
		t.Errorf("current should stay empty, got size %d", ps.Current().Size())
	}
}

// TestIPPrefixSet_InitEmptyTablesIsLoaded confirms an empty source is a valid
// answer, not a failure: callers must not infer "loaded" from the size.
func TestIPPrefixSet_InitEmptyTablesIsLoaded(t *testing.T) {
	ps, _, _ := newTestRepo(t, "")

	loaded, err := ps.Init(context.Background())
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	if !loaded {
		t.Fatal("empty tables are still a successful load")
	}
	if ps.Current().Size() != 0 {
		t.Errorf("size = %d, want 0", ps.Current().Size())
	}
}

// TestIPPrefixSet_InitIsIdempotent confirms a second Init is a no-op refresh
// rather than a second publish.
func TestIPPrefixSet_InitIsIdempotent(t *testing.T) {
	ps, _, _ := newTestRepo(t, "192.0.2.0/24\n")

	if loaded, err := ps.Init(context.Background()); err != nil || !loaded {
		t.Fatalf("first Init: loaded=%v err=%v", loaded, err)
	}
	first := ps.Status().LoadedAt

	time.Sleep(2 * time.Millisecond)
	if loaded, err := ps.Init(context.Background()); err != nil || !loaded {
		t.Fatalf("second Init: loaded=%v err=%v", loaded, err)
	}
	if !ps.Status().LoadedAt.Equal(first) {
		t.Error("Init should stamp the tables' mtime, which does not move")
	}
	if !ps.Contains(netip.MustParseAddr("192.0.2.5")) {
		t.Error("the cohort should still be there")
	}
}

// TestIPPrefixSet_InitStampsTheNewestTableMTime is the regression test for
// the cache-age bug: Init used to stamp time.Now(), so a cache from days
// ago looked fresh for a whole refresh interval. Both tables are backdated
// into the past on different cadences, so the stamp must be the newest
// table's mtime: not now, and not the table untouched for two days.
func TestIPPrefixSet_InitStampsTheNewestTableMTime(t *testing.T) {
	ps, repo, work := newTestRepo(t, "192.0.2.0/24\n")

	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = work
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=test", "GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=test", "GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	if err := os.WriteFile(filepath.Join(work, "networks.txt"), []byte("198.51.100.0/24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	git("add", "networks.txt")
	git("commit", "-m", "add networks")
	git("push", "origin", "main")
	if _, err := repo.Update(context.Background()); err != nil {
		t.Fatalf("seed second table: %v", err)
	}
	ps.files = []string{"blocklist.txt", "networks.txt"}

	now := time.Now()
	fresh := now.Add(-time.Hour).Truncate(time.Second)
	stale := now.Add(-48 * time.Hour).Truncate(time.Second)
	if err := os.Chtimes(repo.FilePath("blocklist.txt"), fresh, fresh); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(repo.FilePath("networks.txt"), stale, stale); err != nil {
		t.Fatal(err)
	}

	if loaded, err := ps.Init(context.Background()); err != nil || !loaded {
		t.Fatalf("Init: loaded=%v err=%v", loaded, err)
	}
	if got := ps.Status().LoadedAt; got.IsZero() || got.Before(fresh.Add(-time.Minute)) || got.After(fresh.Add(30*time.Minute)) {
		t.Errorf("LoadedAt = %s, want the newest table's mtime %s (stale table %s, now %s)", got, fresh, stale, now)
	}
}

// TestIPPrefixSet_ReloadDoesNotReparseOnUnchangedFetch confirms reload stays
// cheap: a fetch that reports no change publishes nothing, so the tables are
// not parsed again.
func TestIPPrefixSet_ReloadDoesNotReparseOnUnchangedFetch(t *testing.T) {
	ps, _, _ := newTestRepo(t, "192.0.2.0/24\n")
	if _, err := ps.Init(context.Background()); err != nil {
		t.Fatal(err)
	}

	cohort, err := ps.reload(context.Background())
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if cohort != nil {
		t.Fatalf("an unchanged fetch must publish nothing, got size %d", cohort.Size())
	}
}

// TestIPPrefixSet_ReloadRepublishesOnUpstreamChange confirms a fetch that moves
// HEAD publishes the new tables.
func TestIPPrefixSet_ReloadRepublishesOnUpstreamChange(t *testing.T) {
	ps, _, work := newTestRepo(t, "192.0.2.0/24\n")
	if _, err := ps.Init(context.Background()); err != nil {
		t.Fatal(err)
	}

	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = work
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=test", "GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=test", "GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	if err := os.WriteFile(filepath.Join(work, "blocklist.txt"), []byte("192.0.2.0/24\n198.51.100.0/24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	git("add", "blocklist.txt")
	git("commit", "-m", "v2")
	git("push", "origin", "main")

	cohort, err := ps.reload(context.Background())
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if cohort == nil {
		t.Fatal("a changed fetch must publish the new tables")
	}
	if cohort.Size() != 2 {
		t.Errorf("cohort size = %d, want 2", cohort.Size())
	}
	if !cohort.ContainsAddr(netip.MustParseAddr("198.51.100.5")) {
		t.Error("the new entry is missing from the published cohort")
	}
}
