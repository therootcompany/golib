package ippolicy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/therootcompany/golib/net/dnsresolver"
	"github.com/therootcompany/golib/net/ipcohort"
	"github.com/therootcompany/golib/sync/cacheable"
)

const DefaultDomainSetRefreshInterval = 5 * time.Minute

type domainSources struct {
	staticPrefixes []string
	domains        []string
}

// DomainFailure is one domain whose lookup failed during a refresh cycle.
type DomainFailure struct {
	Domain string
	Err    error
	// Kept is the number of previously resolved addresses retained for the
	// domain. Zero means there was no prior data to keep.
	Kept int
}

// ResolveError aggregates every lookup failure of one refresh cycle, so a
// caller in package main can report them individually instead of the library
// logging them.
type ResolveError struct {
	Failures []DomainFailure
}

func (e *ResolveError) Error() string {
	parts := make([]string, 0, len(e.Failures))
	for _, f := range e.Failures {
		parts = append(parts, fmt.Sprintf("resolve %s: %v", f.Domain, f.Err))
	}
	return strings.Join(parts, "; ")
}

// Unwrap lets errors.Is and errors.As reach each individual lookup error.
func (e *ResolveError) Unwrap() []error {
	err := make([]error, 0, len(e.Failures))
	for _, f := range e.Failures {
		err = append(err, f.Err)
	}
	return err
}

type DomainSet struct {
	ctx        context.Context
	cancel     context.CancelFunc
	sources    atomic.Pointer[domainSources]
	resolved   atomic.Pointer[map[string][]string]
	cohort     atomic.Pointer[ipcohort.Cohort]
	resolver   *dnsresolver.Resolver
	start      sync.Once
	interval   time.Duration
	lastErr    atomic.Pointer[error]
	lastUpdate atomic.Pointer[cacheable.UpdateStatus]
}

func EmptyDomainSet() *DomainSet {
	ds := &DomainSet{}
	ds.cohort.Store(&ipcohort.Cohort{})
	return ds
}

func NewDomainSetFromEntries(ctx context.Context, entries []string, interval time.Duration) *DomainSet {
	static, domains := splitEntries(entries)
	return NewDomainSet(ctx, static, domains, interval)
}

func (ds *DomainSet) ReplaceEntries(entries []string) {
	static, domains := splitEntries(entries)
	ds.Replace(static, domains)
}

func splitEntries(entries []string) (static, domains []string) {
	for _, entry := range entries {
		if net.ParseIP(entry) != nil {
			static = append(static, entry)
		} else if _, _, err := net.ParseCIDR(entry); err == nil {
			static = append(static, entry)
		} else {
			domains = append(domains, entry)
		}
	}
	return static, domains
}

// NewDomainSet creates a DomainSet from pre-parsed inputs.
// staticPrefixes is a list of CIDRs or bare IPs.
// domains is a list of hostnames to resolve periodically.
func NewDomainSet(ctx context.Context, staticPrefixes []string, domains []string, interval time.Duration) *DomainSet {
	if interval <= 0 {
		interval = DefaultDomainSetRefreshInterval
	}
	setCtx, cancel := context.WithCancel(ctx)
	ds := &DomainSet{ctx: setCtx, cancel: cancel, interval: interval}
	ds.resolver = dnsresolver.New()
	ds.sources.Store(&domainSources{
		staticPrefixes: append([]string(nil), staticPrefixes...),
		domains:        append([]string(nil), domains...),
	})

	ds.cohort.Store(&ipcohort.Cohort{})

	emptyResolved := make(map[string][]string)
	ds.resolved.Store(&emptyResolved)

	if err := ds.rebuildCohort(); err != nil {
		errCopy := err
		ds.lastErr.Store(&errCopy)
		status := cacheable.UpdateUnknown
		ds.lastUpdate.Store(&status)
	}

	return ds
}

// Resolver exposes the DNS resolver this set uses, so a caller can inspect or
// replace it (for example to point at a local resolver).
func (ds *DomainSet) Resolver() *dnsresolver.Resolver { return ds.resolver }

// LastError reports the error from the most recent refresh cycle, if any.
func (ds *DomainSet) LastError() error {
	if p := ds.lastErr.Load(); p != nil {
		return *p
	}
	return nil
}

// LastUpdate reports the outcome of the most recent refresh cycle.
func (ds *DomainSet) LastUpdate() cacheable.UpdateStatus {
	if p := ds.lastUpdate.Load(); p != nil {
		return *p
	}
	return cacheable.UpdateUnknown
}

// report records the cycle outcome for LastError and LastUpdate.
func (ds *DomainSet) report(status cacheable.UpdateStatus, err error) {
	errCopy := err
	s := status
	ds.lastErr.Store(&errCopy)
	ds.lastUpdate.Store(&s)
}

// cycle resolves the domains and rebuilds the cohort, joining every failure.
// It returns the outcome of the attempt: UpdateUnknown if anything failed,
// UpdateChanged if the published cohort differs from the previous one, otherwise
// UpdateUnchanged.
func (ds *DomainSet) cycle(ctx context.Context) (cacheable.UpdateStatus, error) {
	before := ds.cohort.Load()
	err := errors.Join(ds.resolveDomains(ctx), ds.rebuildCohort())
	if err != nil {
		return cacheable.UpdateUnknown, err
	}
	after := ds.cohort.Load()
	if before == nil || after == nil || before.Size() != after.Size() {
		return cacheable.UpdateChanged, nil
	}
	return cacheable.UpdateUnchanged, nil
}

func (ds *DomainSet) Replace(staticPrefixes, domains []string) {
	ds.sources.Store(&domainSources{
		staticPrefixes: append([]string(nil), staticPrefixes...),
		domains:        append([]string(nil), domains...),
	})
	ds.report(ds.cycle(ds.ctx))
}

var _ cacheable.Tickable = (*DomainSet)(nil)

// Current returns the current immutable address cohort.
func (ds *DomainSet) Current() *ipcohort.Cohort {
	return ds.cohort.Load()
}

// Start starts at most one optional background DNS refresh ticker.
func (ds *DomainSet) Start(ctx context.Context, interval time.Duration) {
	ds.start.Do(func() {
		if interval <= 0 {
			interval = ds.interval
		}
		go ds.refreshLoop(ctx, interval)
	})
}

func (ds *DomainSet) Stop() error {
	if ds != nil && ds.cancel != nil {
		ds.cancel()
	}
	return nil
}

func (ds *DomainSet) Contains(addr netip.Addr) bool {
	cohort := ds.cohort.Load()
	if cohort == nil {
		cohort = &ipcohort.Cohort{}
		ds.cohort.CompareAndSwap(nil, cohort)
	}
	return cohort.ContainsAddr(addr)
}

func (ds *DomainSet) refreshLoop(ctx context.Context, interval time.Duration) {
	status, err := ds.cycle(ctx)
	ds.report(status, err)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ds.ctx.Done():
			return
		case <-ticker.C:
			status, err := ds.cycle(ctx)
			ds.report(status, err)
		}
	}
}

func (ds *DomainSet) resolveDomains(ctx context.Context) error {
	sources := ds.sources.Load()
	if sources == nil || len(sources.domains) == 0 {
		return nil
	}

	prev := *ds.resolved.Load()
	next := make(map[string][]string, len(sources.domains))
	var failures []DomainFailure

	resolver := ds.resolver
	if resolver == nil {
		resolver = dnsresolver.New()
	}
	for _, domain := range sources.domains {
		ips, _, err := resolver.LookupIP(ctx, domain)

		if err != nil {
			if errors.Is(err, dnsresolver.ErrNoAddresses) || errors.Is(err, dnsresolver.ErrNameNotFound) {
				// A definitive no-such-name result removes old addresses.
				continue
			}
			// A transient failure keeps the prior addresses; the caller reads it
			// from LastError.
			old := prev[domain]
			if len(old) > 0 {
				next[domain] = old
			}
			failures = append(failures, DomainFailure{Domain: domain, Err: err, Kept: len(old)})
			continue
		}
		if len(ips) == 0 {
			// A successful empty result removes old addresses.
			continue
		}

		addrs := make([]string, 0, len(ips))
		for _, ip := range ips {
			addrs = append(addrs, ip.String())
		}
		next[domain] = addrs
	}

	ds.resolved.Store(&next)
	if len(failures) == 0 {
		return nil
	}
	return &ResolveError{Failures: failures}
}

func (ds *DomainSet) rebuildCohort() error {
	var all []string
	sources := ds.sources.Load()
	if sources == nil {
		return nil
	}
	all = append(all, sources.staticPrefixes...)

	resolved := *ds.resolved.Load()
	for _, addrs := range resolved {
		for _, addr := range addrs {
			all = append(all, addr+"/32")
		}
	}

	cohort, err := ipcohort.Parse(all)
	if err != nil {
		return fmt.Errorf("parse domain cohort: %w", err)
	}
	if cohort != nil {
		ds.cohort.Store(cohort)
	}
	return nil
}
