// Package ippolicy manages IP policy sources and evaluates client addresses.
package ippolicy

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/therootcompany/golib/net/ipcohort"
	"github.com/therootcompany/golib/net/iplist"
	"github.com/therootcompany/golib/sync/cacheable"
)

type Config struct {
	Whitelist       *iplist.IPList
	Blacklist       *IPPrefixSet
	BlacklistExtra  *iplist.IPList
	RefreshInterval time.Duration
}

// Decision is the mutually exclusive result of evaluating an address.
type Decision uint8

const (
	Blacklisted Decision = iota
	Unlisted
	Whitelisted
)

func (d Decision) String() string {
	switch d {
	case Blacklisted:
		return "blacklisted"
	case Unlisted:
		return "unlisted"
	case Whitelisted:
		return "whitelisted"
	default:
		return fmt.Sprintf("decision(%d)", d)
	}
}

// Evaluator is an immutable policy snapshot. It is safe to use concurrently.
type Evaluator struct {
	whitelist      *ipcohort.Cohort
	blacklist      *ipcohort.Cohort
	blacklistExtra *ipcohort.Cohort
}

// Evaluate returns the decision for addr. A whitelist match always wins.
func (e *Evaluator) Evaluate(addr netip.Addr) Decision {
	if e == nil {
		return Unlisted
	}
	if e.whitelist != nil && e.whitelist.ContainsAddr(addr) {
		return Whitelisted
	}
	if (e.blacklistExtra != nil && e.blacklistExtra.ContainsAddr(addr)) ||
		(e.blacklist != nil && e.blacklist.ContainsAddr(addr)) {
		return Blacklisted
	}
	return Unlisted
}

// Policy owns policy source loading and publishes immutable Evaluator snapshots.
type Policy struct {
	whitelist            *DomainSet
	blacklistExtra       *DomainSet
	blacklist            *IPPrefixSet
	whitelistSource      *iplist.IPList
	blacklistExtraSource *iplist.IPList

	current  atomic.Pointer[Evaluator]
	loadedAt atomic.Pointer[time.Time]
	refresh  cacheable.Refresh
	loadMu   sync.Mutex
	interval time.Duration
	start    sync.Once
	cancel   context.CancelFunc
}

var (
	_ cacheable.Cacheable[Evaluator] = (*Policy)(nil)
	_ cacheable.Mutable[Evaluator]   = (*Policy)(nil)
	_ cacheable.Inspectable          = (*Policy)(nil)
	_ cacheable.Tickable             = (*Policy)(nil)
)

// New creates a Policy from the given sources. The caller owns the sources and
// must stop them separately or through Policy.Stop.
func New(ctx context.Context, config Config) *Policy {
	p := &Policy{interval: config.RefreshInterval}
	if p.interval <= 0 {
		p.interval = DefaultDomainSetRefreshInterval
	}
	if config.Whitelist == nil {
		return p
	}

	p.whitelistSource = config.Whitelist
	p.whitelist = NewDomainSetFromEntries(ctx, sourceEntries(config.Whitelist), DefaultDomainSetRefreshInterval)
	if config.BlacklistExtra != nil {
		p.blacklistExtraSource = config.BlacklistExtra
		p.blacklistExtra = NewDomainSetFromEntries(ctx, sourceEntries(config.BlacklistExtra), DefaultDomainSetRefreshInterval)
	} else {
		p.blacklistExtra = EmptyDomainSet()
	}
	p.blacklist = config.Blacklist
	return p
}

// Current returns the last published evaluator without blocking.
func (p *Policy) Current() *Evaluator { return p.current.Load() }

// lastGood returns the current evaluator, or an empty one when nothing has loaded.
func (p *Policy) lastGood() *Evaluator {
	if evaluator := p.Current(); evaluator != nil {
		return evaluator
	}
	return &Evaluator{}
}

func (p *Policy) Due(ctx context.Context) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	status := p.Status()
	return !status.HasValue || status.StaleAt.IsZero() || !time.Now().Before(status.StaleAt), nil
}

// Revalidate refreshes the policy sources when one is due and returns the Handle
// for the run that is or becomes current - the one this call started, or the one
// already in flight - and nil only when no refresh is due and none is running.
// Waiting on a nil Handle is a no-op.
func (p *Policy) Revalidate(ctx context.Context) (*cacheable.Handle, error) {
	due, err := p.Due(ctx)
	if err != nil || !due {
		return nil, err
	}
	handle := p.refresh.Begin()
	if handle == nil {
		// A run is already in flight; hand back its handle so the caller
		// can wait on it.
		return p.refresh.Current(), nil
	}
	go func() { p.refresh.Finish(p.update(ctx)) }()
	return handle, nil
}

// update reloads every source, publishes the new snapshot, and returns the
// outcome of the attempt. Soft DNS failures are joined into the returned error
// without failing the refresh.
func (p *Policy) update(ctx context.Context) (cacheable.UpdateStatus, error) {
	p.loadMu.Lock()
	defer p.loadMu.Unlock()

	if p.whitelistSource == nil {
		if err := p.publish(); err != nil {
			return cacheable.UpdateUnknown, err
		}
		return cacheable.UpdateUnchanged, nil
	}

	changed, soft, err := p.reload(ctx)
	if err != nil {
		return cacheable.UpdateUnknown, err
	}

	status := cacheable.UpdateUnchanged
	if changed {
		status = cacheable.UpdateChanged
	}
	if err := p.publish(); err != nil {
		return cacheable.UpdateUnknown, err
	}
	return status, errors.Join(soft...)
}

// reload loads each source in turn and waits for its refresh. It reports
// whether anything changed and the soft (non-fatal) per-source errors.
func (p *Policy) reload(ctx context.Context) (changed bool, soft []error, err error) {
	if changed, err = reloadSource(ctx, p.whitelistSource); err != nil {
		return false, nil, err
	}
	p.whitelist.ReplaceEntries(sourceEntries(p.whitelistSource))
	// DNS failures are soft: the snapshot still publishes, and the caller
	// reads them from Status().LastError.
	if domainErr := p.whitelist.LastError(); domainErr != nil {
		soft = append(soft, domainErr)
	}
	if p.whitelist.LastUpdate() == cacheable.UpdateChanged {
		changed = true
	}

	if p.blacklistExtraSource != nil {
		if extraChanged, err := reloadSource(ctx, p.blacklistExtraSource); err != nil {
			return false, nil, err
		} else {
			changed = changed || extraChanged
		}
		p.blacklistExtra.ReplaceEntries(sourceEntries(p.blacklistExtraSource))
		if domainErr := p.blacklistExtra.LastError(); domainErr != nil {
			soft = append(soft, domainErr)
		}
		if p.blacklistExtra.LastUpdate() == cacheable.UpdateChanged {
			changed = true
		}
	}

	if p.blacklist != nil {
		handle, err := p.blacklist.Revalidate(ctx)
		if err != nil {
			return false, nil, err
		}
		status, err := handle.Wait(ctx)
		if err != nil {
			return false, nil, err
		}
		if status == cacheable.UpdateChanged {
			changed = true
		}
	}
	return changed, soft, nil
}

// reloadSource waits for a list source's refresh and reports whether it changed.
func reloadSource(ctx context.Context, source *iplist.IPList) (bool, error) {
	handle, err := source.Revalidate(ctx)
	if err != nil {
		return false, err
	}
	status, err := handle.Wait(ctx)
	if err != nil {
		return false, err
	}
	return status == cacheable.UpdateChanged, nil
}

func (p *Policy) publish() error {
	e := &Evaluator{}
	if p.whitelist != nil {
		e.whitelist = p.whitelist.Current()
	}
	if p.blacklistExtra != nil {
		e.blacklistExtra = p.blacklistExtra.Current()
	}
	if p.blacklist != nil {
		e.blacklist = p.blacklist.Current()
	}
	p.current.Store(e)
	now := time.Now()
	p.loadedAt.Store(&now)
	return nil
}

func (p *Policy) Set(e *Evaluator) error {
	if e == nil {
		return p.Clear()
	}
	p.current.Store(e)
	now := time.Now()
	p.loadedAt.Store(&now)
	return nil
}

func (p *Policy) Clear() error {
	p.current.Store(&Evaluator{})
	p.loadedAt.Store(nil)
	return nil
}

func (p *Policy) Status() cacheable.Status {
	loadedAt := time.Time{}
	if t := p.loadedAt.Load(); t != nil {
		loadedAt = *t
	}
	status := cacheable.Status{LoadedAt: loadedAt, HasValue: p.Current() != nil}
	if !loadedAt.IsZero() {
		status.StaleAt = loadedAt.Add(p.interval)
	}
	return status
}

// Start begins an optional background revalidation of the policy sources at
// interval. A zero interval uses the domain set default. Each source decides
// for itself whether a refresh is due, so ticking the policy does not force a
// fetch of every source on every tick. Start is optional: a policy refreshed by
// Revalidate needs no ticker.
func (p *Policy) Start(ctx context.Context, interval time.Duration) {
	p.start.Do(func() {
		if interval <= 0 {
			interval = DefaultDomainSetRefreshInterval
		}
		tickCtx, cancel := context.WithCancel(ctx)
		p.cancel = cancel
		go func() {
			ticker := time.NewTicker(interval)
			defer ticker.Stop()
			for {
				select {
				case <-tickCtx.Done():
					return
				case <-ticker.C:
					_, _ = p.Revalidate(tickCtx)
				}
			}
		}()
	})
}

// Stop stops the background ticker and the policy sources' refresh work, and
// waits for any in-flight refresh. It is safe without a matching Start.
func (p *Policy) Stop() error {
	if p == nil {
		return nil
	}
	if p.cancel != nil {
		p.cancel()
	}
	var errs []error
	if p.whitelist != nil {
		errs = appendStopError(errs, p.whitelist.Stop())
	}
	if p.blacklistExtra != nil {
		errs = appendStopError(errs, p.blacklistExtra.Stop())
	}
	if p.blacklist != nil {
		errs = appendStopError(errs, p.blacklist.Stop())
	}
	return errors.Join(errs...)
}

func appendStopError(errs []error, err error) []error {
	if err != nil {
		return append(errs, err)
	}
	return errs
}

func sourceEntries(source *iplist.IPList) []string {
	entries := source.Current()
	if entries == nil {
		return nil
	}
	return *entries
}
