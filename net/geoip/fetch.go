package geoip

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/therootcompany/golib/https"
	"github.com/therootcompany/golib/net/httpcache"
	"github.com/therootcompany/golib/sync/cacheable"
)

const (
	DefaultFailureBackoff = 6 * time.Hour
	DefaultRefreshTimeout = 24*time.Hour + time.Minute + 7*time.Second
)

// GeoIPDB downloads the GeoLite2 archives named by a GeoIP.conf. It
// implements dataset.Upstream and keeps freshness/backoff policy in the
// httpcache layer.
type GeoIPDB struct {
	ConfPath       string
	Dir            string
	BaseURL        string
	FreshDays      int
	FailureBackoff time.Duration
	RefreshTimeout time.Duration
	HTTPClient     *http.Client

	conf       *Conf
	auth       http.Header
	maxAge     time.Duration
	cachers    []*httpcache.Cacher
	current    atomic.Pointer[Databases]
	start      sync.Once
	generation atomic.Uint64
	cancel     context.CancelFunc
	loadedAt   atomic.Pointer[time.Time]
	refresh    cacheable.Refresh
	local      bool
}

// NewGeoIPDB parses confPath and creates a fetcher for its editions.
func NewGeoIPDB(confPath string) (*GeoIPDB, error) {
	data, err := os.ReadFile(confPath)
	if err != nil {
		return nil, err
	}
	conf, err := ParseConf(string(data))
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", confPath, err)
	}
	if len(conf.EditionIDs) == 0 {
		return nil, fmt.Errorf("no EditionIDs found in %s", confPath)
	}
	dir := conf.DatabaseDirectory
	if dir == "" {
		dir = "."
	}
	return &GeoIPDB{ConfPath: confPath, Dir: dir, BaseURL: conf.BaseURL, conf: conf}, nil
}

func (f *GeoIPDB) ready() error {
	if f.auth != nil {
		return nil
	}
	f.auth = http.Header{"Authorization": []string{
		"Basic " + base64.StdEncoding.EncodeToString([]byte(f.conf.AccountID+":"+f.conf.LicenseKey)),
	}}
	freshDays := f.FreshDays
	if freshDays <= 0 {
		freshDays = 3
	}
	f.maxAge = time.Duration(freshDays) * 24 * time.Hour
	backoff := f.FailureBackoff
	if backoff == 0 {
		backoff = DefaultFailureBackoff
	}
	base := f.BaseURL
	if base == "" {
		base = DownloadBase
	}
	client := f.HTTPClient
	if client == nil {
		client = https.NewSlowClient(5 * time.Minute)
	}
	f.cachers = make([]*httpcache.Cacher, 0, len(f.conf.EditionIDs))
	for _, edition := range f.conf.EditionIDs {
		path := filepath.Join(f.Dir, TarGzName(edition))
		cacher := httpcache.NewWith(base+"/"+edition+"/download?suffix=tar.gz", path, client)
		cacher.MaxAge = f.maxAge
		cacher.FailureBackoff = backoff
		cacher.Header = f.auth
		f.cachers = append(f.cachers, cacher)
	}
	return nil
}

// Fetch downloads all configured editions and reports whether any changed.
var (
	_ cacheable.Cacheable[Databases] = (*GeoIPDB)(nil)
	_ cacheable.Mutable[Databases]   = (*GeoIPDB)(nil)
	_ cacheable.Inspectable          = (*GeoIPDB)(nil)
	_ cacheable.Tickable             = (*GeoIPDB)(nil)
)

// Current returns the newest completed City+ASN snapshot without blocking.
func (f *GeoIPDB) Current() *Databases {
	return f.current.Load()
}

// Due reports whether the source should be revalidated. The fetcher
// delegates freshness checks to httpcache, so this is deliberately cheap.
func (f *GeoIPDB) Due(ctx context.Context) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	status := f.Status()
	return !status.HasValue || status.StaleAt.IsZero() || !time.Now().Before(status.StaleAt), nil
}

// Revalidate fetches archives when stale and publishes City and ASN together.
// It returns the Handle for the run that is or becomes current - the one this
// call started, or the one already in flight - and nil only when no refresh is
// due and none is running. Waiting on a nil Handle is a no-op.
func (f *GeoIPDB) Revalidate(ctx context.Context) (*cacheable.Handle, error) {
	due, err := f.Due(ctx)
	if err != nil || !due {
		return nil, err
	}
	handle := f.refresh.Begin()
	if handle == nil {
		// A run is already in flight; hand back its handle so the caller
		// can wait on it.
		return f.refresh.Current(), nil
	}
	go func() {
		timeout := f.RefreshTimeout
		if timeout <= 0 {
			timeout = DefaultRefreshTimeout
		}
		refreshCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
		defer cancel()
		f.refresh.Finish(f.update(refreshCtx))
	}()
	return handle, nil
}

func (f *GeoIPDB) update(ctx context.Context) (cacheable.UpdateStatus, error) {
	generation := f.generation.Load()
	status, err := f.Update(ctx)
	if err != nil {
		return cacheable.UpdateUnknown, err
	}
	if status != cacheable.UpdateChanged && f.current.Load() != nil {
		return status, nil
	}
	databases, err := Open(f.Dir)
	if err != nil {
		return cacheable.UpdateUnknown, err
	}
	if f.generation.Load() != generation {
		_ = databases.Close()
		return cacheable.UpdateUnchanged, nil
	}
	previous := f.current.Swap(databases)
	if previous != nil {
		_ = previous.Close()
	}
	now := time.Now()
	f.loadedAt.Store(&now)
	return cacheable.UpdateChanged, nil
}

func (f *GeoIPDB) Set(databases *Databases) error {
	f.generation.Add(1)
	previous := f.current.Swap(databases)
	if previous != nil && previous != databases {
		_ = previous.Close()
	}
	if databases != nil {
		now := time.Now()
		f.loadedAt.Store(&now)
	} else {
		f.loadedAt.Store(nil)
	}
	return nil
}

func (f *GeoIPDB) Clear() error {
	return f.Set(nil)
}

func (f *GeoIPDB) Status() cacheable.Status {
	loadedAt := time.Time{}
	if t := f.loadedAt.Load(); t != nil {
		loadedAt = *t
	}
	status := cacheable.Status{LoadedAt: loadedAt, HasValue: f.Current() != nil}
	if !loadedAt.IsZero() && f.maxAge > 0 {
		status.StaleAt = loadedAt.Add(f.maxAge)
	}
	return status
}

// Start starts at most one optional background revalidation ticker.
func (f *GeoIPDB) Start(ctx context.Context, interval time.Duration) {
	f.start.Do(func() {
		if interval <= 0 {
			interval = time.Hour
		}
		tickCtx, cancel := context.WithCancel(ctx)
		f.cancel = cancel
		go func() {
			ticker := time.NewTicker(interval)
			defer ticker.Stop()
			for {
				select {
				case <-tickCtx.Done():
					return
				case <-ticker.C:
					_, _ = f.Revalidate(tickCtx)
				}
			}
		}()
	})
}

// Stop stops the optional background ticker and waits for any in-flight
// refresh to finish or reach RefreshTimeout. It is safe to call repeatedly.
func (f *GeoIPDB) Stop() error {
	if f == nil {
		return nil
	}
	if f.cancel != nil {
		f.cancel()
	}
	timeout := f.RefreshTimeout
	if timeout <= 0 {
		timeout = DefaultRefreshTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return f.refresh.Stop(ctx)
}

func NewLocalGeoIPDB(dir string) *GeoIPDB {
	return &GeoIPDB{Dir: dir, local: true, maxAge: time.Hour}
}

func (f *GeoIPDB) Update(ctx context.Context) (cacheable.UpdateStatus, error) {
	if f.local {
		if err := ctx.Err(); err != nil {
			return cacheable.UpdateUnknown, err
		}
		if f.Current() != nil {
			return cacheable.UpdateChanged, nil
		}
	} else if err := f.ready(); err != nil {
		return cacheable.UpdateUnknown, err
	}
	updated := false
	for _, cacher := range f.cachers {
		if err := ctx.Err(); err != nil {
			return cacheable.UpdateUnknown, err
		}
		status, err := cacher.Update(ctx)
		if err != nil {
			return cacheable.UpdateUnknown, err
		}
		if status == cacheable.UpdateChanged {
			updated = true
		}
	}
	if updated {
		return cacheable.UpdateChanged, nil
	}
	return cacheable.UpdateUnchanged, nil
}
