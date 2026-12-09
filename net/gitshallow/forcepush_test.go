package gitshallow_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/therootcompany/golib/net/gitshallow"
	"github.com/therootcompany/golib/sync/cacheable"
)

// gitRevParse runs git rev-parse in dir and returns the trimmed output.
func gitRevParse(t *testing.T, dir string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"rev-parse"}, args...)...)
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

// TestRepo_ForcePushRecovery verifies that Update transparently picks up an
// upstream history rewrite. The previous pull-based flow could fail with
// "refusing to merge unrelated histories"; the current fetch+reset must
// succeed and install the new HEAD.
func TestRepo_ForcePushRecovery(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}

	root := t.TempDir()
	upstream := filepath.Join(root, "upstream.git") // bare
	scratch := filepath.Join(root, "scratch")       // working copy that rewrites history
	clone := filepath.Join(root, "clone")           // gitshallow clone under test

	mustGit := func(t *testing.T, dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=test", "GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=test", "GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v (in %s): %v\n%s", args, dir, err, out)
		}
	}

	// Bare upstream.
	if err := os.MkdirAll(upstream, 0o755); err != nil {
		t.Fatal(err)
	}
	mustGit(t, upstream, "init", "--bare", "--initial-branch=main")

	// Scratch working copy with one commit, push to upstream.
	if err := os.MkdirAll(scratch, 0o755); err != nil {
		t.Fatal(err)
	}
	mustGit(t, scratch, "init", "--initial-branch=main")
	mustGit(t, scratch, "remote", "add", "origin", upstream)
	if err := os.WriteFile(filepath.Join(scratch, "data.txt"), []byte("v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustGit(t, scratch, "add", "data.txt")
	mustGit(t, scratch, "commit", "-m", "v1")
	mustGit(t, scratch, "push", "-u", "origin", "main")

	// The lease has to match the remote's ref, so record it before the rewrite.
	v1, err := gitRevParse(t, scratch, "HEAD")
	if err != nil {
		t.Fatal(err)
	}

	// gitshallow clones, reads v1.
	repo := gitshallow.New(upstream, clone, 1, "main")
	if updated, err := repo.Update(t.Context()); err != nil {
		t.Fatalf("first Update: %v", err)
	} else if updated != cacheable.UpdateChanged {
		t.Fatal("first Update: expected changed")
	}
	got, err := os.ReadFile(filepath.Join(clone, "data.txt"))
	if err != nil {
		t.Fatalf("read v1: %v", err)
	}
	if string(got) != "v1\n" {
		t.Fatalf("v1: got %q want %q", got, "v1\n")
	}

	// Rewrite upstream history with an unrelated commit and force-push.
	mustGit(t, scratch, "switch", "--orphan", "fresh")
	mustGit(t, scratch, "rm", "-rf", "--ignore-unmatch", ".")
	if err := os.WriteFile(filepath.Join(scratch, "data.txt"), []byte("v2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustGit(t, scratch, "add", "data.txt")
	mustGit(t, scratch, "commit", "-m", "v2")
	mustGit(t, scratch, "branch", "-M", "main")
	// --force-with-lease, not --force: the rewrite must be permitted by the
	// guard rather than bypass it, and the expected value is the commit the
	// remote still has. A wrapper that forbids `push --force` allows this.
	mustGit(t, scratch, "push", "--force-with-lease=main:"+v1, "origin", "main")

	// gitshallow must recover — fetch+reset, not pull --ff-only.
	// Use a fresh instance: the same *Repo has a 1s debounce that would
	// skip the follow-up fetch in this test's wall-clock window.
	repo2 := gitshallow.New(upstream, clone, 1, "main")
	updated, err := repo2.Update(t.Context())
	if err != nil {
		t.Fatalf("post-rewrite Update: %v", err)
	}
	if updated != cacheable.UpdateChanged {
		t.Error("post-rewrite Update: expected changed")
	}
	got, err = os.ReadFile(filepath.Join(clone, "data.txt"))
	if err != nil {
		t.Fatalf("read v2: %v", err)
	}
	if string(got) != "v2\n" {
		t.Fatalf("v2: got %q want %q", got, "v2\n")
	}
}
