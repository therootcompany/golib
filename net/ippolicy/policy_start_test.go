package ippolicy

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/therootcompany/golib/net/iplist"
)

func TestPolicyLoadPublishesUpdatedSnapshot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "allowed.tsv")
	if err := os.WriteFile(path, []byte("192.0.2.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	whitelist, err := iplist.NewIPList(t.Context(), iplist.IPListConfig{
		Source: path, CacheDir: t.TempDir(), RefreshInterval: time.Nanosecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	p := New(t.Context(), Config{Whitelist: whitelist, RefreshInterval: time.Nanosecond})
	defer p.Stop()

	evaluator, err := loadAndWait(t.Context(), p)
	if err != nil {
		t.Fatal(err)
	}
	if evaluator.Evaluate(netip.MustParseAddr("192.0.2.1")) != Whitelisted {
		t.Fatal("initial whitelist did not match")
	}
	if err := os.WriteFile(path, []byte("192.0.2.2\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	evaluator, err = loadAndWait(t.Context(), p)
	if err != nil {
		t.Fatal(err)
	}
	if evaluator.Evaluate(netip.MustParseAddr("192.0.2.2")) != Whitelisted {
		t.Fatal("updated whitelist did not match")
	}
}

// TestPolicyStartTicksSources confirms Policy implements Tickable: Start
// revalidates the sources in the background, and Stop halts it.
func TestPolicyStartTicksSources(t *testing.T) {
	path := filepath.Join(t.TempDir(), "allowed.tsv")
	if err := os.WriteFile(path, []byte("192.0.2.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	whitelist, err := iplist.NewIPList(t.Context(), iplist.IPListConfig{
		Source: path, CacheDir: t.TempDir(), RefreshInterval: time.Nanosecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	p := New(t.Context(), Config{Whitelist: whitelist, RefreshInterval: time.Nanosecond})

	if _, err := loadAndWait(t.Context(), p); err != nil {
		t.Fatal(err)
	}

	// Edit the source out from under the policy; the ticker must notice.
	if err := os.WriteFile(path, []byte("192.0.2.3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p.Start(t.Context(), 10*time.Millisecond)
	defer p.Stop()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if p.Current().Evaluate(netip.MustParseAddr("192.0.2.3")) == Whitelisted {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("background revalidation never picked up the change")
}
