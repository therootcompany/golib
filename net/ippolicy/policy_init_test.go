package ippolicy

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/therootcompany/golib/net/gitshallow"
	"github.com/therootcompany/golib/net/iplist"
)

func TestPolicyInitWarmsBlacklistWithoutNetwork(t *testing.T) {
	// Seed a real clone, then point the set at an unreachable remote. The
	// tables are still on disk, so Init must serve them; a network fetch
	// would error or hang.
	ps, _, _ := newTestRepo(t, "192.0.2.0/24\n")
	clone := ps.repo.Path
	ps.repo = gitshallow.New("http://127.0.0.1:1/nope.git", clone, 1, "main")

	white := filepath.Join(t.TempDir(), "allowed.tsv")
	if err := os.WriteFile(white, []byte("192.0.2.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	whitelist, err := iplist.NewIPList(t.Context(), iplist.IPListConfig{Source: white, CacheDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}

	p := New(t.Context(), Config{Whitelist: whitelist, Blacklist: ps})
	defer p.Stop()

	loaded, err := p.Init(t.Context())
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	if !loaded {
		t.Fatal("the on-disk sources should report a loaded snapshot")
	}
	if got := p.Current().Evaluate(netip.MustParseAddr("192.0.2.1")); got != Whitelisted {
		t.Errorf("whitelist decision = %s, want %s", got, Whitelisted)
	}
	if got := p.Current().Evaluate(netip.MustParseAddr("192.0.2.5")); got != Blacklisted {
		t.Errorf("cached blacklist decision = %s, want %s", got, Blacklisted)
	}
}

func TestPolicyInitEmptyPolicyFailsOpen(t *testing.T) {
	p := New(t.Context(), Config{})
	defer p.Stop()

	loaded, err := p.Init(t.Context())
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	if loaded {
		t.Error("a policy with no sources must not report loaded")
	}
	if p.Current() == nil {
		t.Fatal("Init should still publish an evaluator")
	}
	if got := p.Current().Evaluate(netip.MustParseAddr("192.0.2.1")); got != Unlisted {
		t.Errorf("decision = %s, want %s", got, Unlisted)
	}
}

func TestPolicyInitCountsFileSources(t *testing.T) {
	dir := t.TempDir()
	white := filepath.Join(dir, "white.tsv")
	black := filepath.Join(dir, "black.tsv")
	if err := os.WriteFile(white, []byte("192.0.2.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(black, []byte("192.0.2.0/24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	whitelist, err := iplist.NewIPList(t.Context(), iplist.IPListConfig{Source: white, CacheDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	blacklistExtra, err := iplist.NewIPList(t.Context(), iplist.IPListConfig{Source: black, CacheDir: dir})
	if err != nil {
		t.Fatal(err)
	}

	p := New(t.Context(), Config{Whitelist: whitelist, BlacklistExtra: blacklistExtra})
	defer p.Stop()

	loaded, err := p.Init(t.Context())
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	if !loaded {
		t.Fatal("sources loaded by their constructors count as loaded")
	}
	if got := p.Current().Evaluate(netip.MustParseAddr("192.0.2.1")); got != Whitelisted {
		t.Errorf("whitelist decision = %s, want %s", got, Whitelisted)
	}
	if got := p.Current().Evaluate(netip.MustParseAddr("192.0.2.2")); got != Blacklisted {
		t.Errorf("blacklist-extra decision = %s, want %s", got, Blacklisted)
	}
}

func TestPolicyInitStampsStatus(t *testing.T) {
	p := New(t.Context(), Config{})
	defer p.Stop()

	if _, err := p.Init(t.Context()); err != nil {
		t.Fatal(err)
	}
	if p.Status().LoadedAt.IsZero() {
		t.Error("Init should stamp the load time")
	}
}
