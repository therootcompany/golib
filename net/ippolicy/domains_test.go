package ippolicy

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/therootcompany/golib/sync/cacheable"
	"time"

	"github.com/therootcompany/golib/net/dnsresolver"
)

// TestDomainSet_ReportsCycles confirms the caller, not the library, hears about
// every refresh cycle: the outcome is on LastUpdate() and LastError().
func TestDomainSet_ReportsCycles(t *testing.T) {
	ds := NewDomainSet(context.Background(), []string{"192.0.2.0/24"}, nil, time.Second)
	defer ds.Stop()

	ds.Start(context.Background(), 10*time.Millisecond)
	time.Sleep(40 * time.Millisecond)

	if err := ds.LastError(); err != nil {
		t.Errorf("LastError = %v, want nil", err)
	}
	if got := ds.LastUpdate(); got != cacheable.UpdateUnchanged {
		t.Errorf("LastUpdate = %v, want unchanged once the cohort is already built", got)
	}
	if ds.Current() == nil || ds.Current().Size() == 0 {
		t.Error("static prefixes must be in the cohort")
	}
}

// unreachableResolver points at the discard port (9), so every lookup fails
// with a transport error - a transient failure, not a definitive NXDOMAIN.
func unreachableResolver() *dnsresolver.Resolver {
	return &dnsresolver.Resolver{
		Servers: []string{"127.0.0.1:9"},
		Timeout: 100 * time.Millisecond,
	}
}

// TestDomainSetReportsTransientFailuresPerDomain confirms the details the
// library used to log are now returned as data: which domain, which error, and
// how many prior addresses were kept.
func TestDomainSetReportsTransientFailuresPerDomain(t *testing.T) {
	ds := NewDomainSet(context.Background(), nil, []string{"a.example.invalid", "b.example.invalid"}, time.Second)
	defer ds.Stop()
	ds.resolver = unreachableResolver()
	ds.Replace(nil, []string{"a.example.invalid", "b.example.invalid"})

	report := ds.LastError()

	var resolveErr *ResolveError
	if !errors.As(report, &resolveErr) {
		t.Fatalf("report = %v, want a *ResolveError", report)
	}
	if len(resolveErr.Failures) != 2 {
		t.Fatalf("failures = %d, want 2", len(resolveErr.Failures))
	}
	for _, f := range resolveErr.Failures {
		if f.Domain == "" {
			t.Error("failure missing domain")
		}
		if f.Kept != 0 {
			t.Errorf("%s: kept = %d, want 0 (no prior data)", f.Domain, f.Kept)
		}
	}
	if err := ds.LastError(); err == nil {
		t.Error("LastError should report the cycle failure")
	}
}

// TestDomainSetKeepsPriorAddressesOnFailure confirms a failed lookup retains
// the previous addresses, and reports how many it retained.
func TestDomainSetKeepsPriorAddressesOnFailure(t *testing.T) {
	ds := NewDomainSet(context.Background(), nil, nil, time.Second)
	defer ds.Stop()

	// Seed a resolved domain as if an earlier cycle succeeded.
	seed := map[string][]string{"a.example.invalid": {"192.0.2.7"}}
	ds.resolved.Store(&seed)
	if err := ds.rebuildCohort(); err != nil {
		t.Fatalf("seed rebuild: %v", err)
	}

	ds.resolver = unreachableResolver()
	ds.Replace(nil, []string{"a.example.invalid"})

	report := ds.LastError()

	var resolveErr *ResolveError
	if !errors.As(report, &resolveErr) || len(resolveErr.Failures) != 1 {
		t.Fatalf("report = %v, want one failure", report)
	}
	if got := resolveErr.Failures[0].Kept; got != 1 {
		t.Errorf("kept = %d, want 1", got)
	}
	if !ds.Contains(netip.MustParseAddr("192.0.2.7")) {
		t.Error("prior address must survive a transient failure")
	}
}
