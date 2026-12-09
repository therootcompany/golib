package ippolicy

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/therootcompany/golib/net/iplist"
)

func TestEnumStrings(t *testing.T) {
	for _, test := range []struct {
		value Decision
		want  string
	}{
		{Blacklisted, "blacklisted"},
		{Unlisted, "unlisted"},
		{Whitelisted, "whitelisted"},
		{Decision(99), "decision(99)"},
	} {
		if got := test.value.String(); got != test.want {
			t.Fatalf("Decision(%d).String() = %q, want %q", test.value, got, test.want)
		}
	}
}

func TestPolicyClearPublishesEmptyEvaluator(t *testing.T) {
	p := New(t.Context(), Config{})
	if err := p.Clear(); err != nil {
		t.Fatal(err)
	}
	if evaluator := p.Current(); evaluator == nil {
		t.Fatal("Clear published nil evaluator")
	}
	if got := p.Current().Evaluate(netip.MustParseAddr("192.0.2.1")); got != Unlisted {
		t.Fatalf("empty evaluator decision = %s, want %s", got, Unlisted)
	}
}

func TestPolicyKeepsSnapshotAfterFailedRefresh(t *testing.T) {
	path := filepath.Join(t.TempDir(), "allowed.tsv")
	if err := os.WriteFile(path, []byte("192.0.2.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	whitelist, err := iplist.NewIPList(t.Context(), iplist.IPListConfig{Source: path, CacheDir: t.TempDir(), RefreshInterval: time.Nanosecond})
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
	if err := os.WriteFile(path, []byte("invalid entry\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	evaluator, err = loadAndWait(t.Context(), p)
	if err == nil {
		t.Fatal("invalid refresh unexpectedly succeeded")
	}
	if evaluator.Evaluate(netip.MustParseAddr("192.0.2.1")) != Whitelisted {
		t.Fatal("failed refresh replaced valid snapshot")
	}
}

func TestPolicyWhitelistPrecedesBlacklistExtra(t *testing.T) {
	dir := t.TempDir()
	white := filepath.Join(dir, "white.tsv")
	black := filepath.Join(dir, "black.tsv")
	if err := os.WriteFile(white, []byte("192.0.2.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(black, []byte("192.0.2.0/24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	whitelist, err := iplist.NewIPList(context.Background(), iplist.IPListConfig{Source: white, CacheDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	blacklistExtra, err := iplist.NewIPList(context.Background(), iplist.IPListConfig{Source: black, CacheDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	p := New(context.Background(), Config{Whitelist: whitelist, BlacklistExtra: blacklistExtra, RefreshInterval: time.Nanosecond})
	defer p.Stop()
	evaluator, err := loadAndWait(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	if evaluator.Evaluate(netip.MustParseAddr("192.0.2.1")) != Whitelisted {
		t.Fatal("whitelist did not take precedence")
	}
	if evaluator.Evaluate(netip.MustParseAddr("192.0.2.2")) != Blacklisted {
		t.Fatal("blacklist extra did not block")
	}
}

// TestPolicySurfacesDNSFailuresToTheCaller confirms a transient resolve failure
// still publishes the snapshot and reaches the caller's logger as data.
func TestPolicySurfacesDNSFailuresToTheCaller(t *testing.T) {
	dir := t.TempDir()
	white := filepath.Join(dir, "white.txt")
	if err := os.WriteFile(white, []byte("a.example.invalid\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	src, err := iplist.NewIPList(context.Background(), iplist.IPListConfig{Source: white, CacheDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	defer src.Stop()

	p := New(context.Background(), Config{Whitelist: src, RefreshInterval: time.Nanosecond})
	defer p.Stop()
	p.whitelist.resolver = unreachableResolver()

	handle, err := p.Revalidate(context.Background())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	_, waitErr := handle.Wait(context.Background())
	if waitErr == nil {
		t.Fatal("the refresh should report the DNS failure")
	}
	var resolveErr *ResolveError
	if !errors.As(waitErr, &resolveErr) {
		t.Errorf("Wait err = %v, want a *ResolveError", waitErr)
	}
	if p.Current() == nil {
		t.Error("the snapshot must still publish")
	}
}
