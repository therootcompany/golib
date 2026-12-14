package httpcache

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sync/singleflight"
)

// Sentinel errors returned by Update; wrap with errors.Is to branch on the
// failure mode. The wrapped error always includes the URL or Path context.
var (
	// ErrUnexpectedStatus is returned when the server replies with a
	// non-200, non-304 response.
	ErrUnexpectedStatus = errors.New("unexpected response status")

	// ErrEmptyResponse is returned when a 200 response body is zero bytes.
	ErrEmptyResponse = errors.New("empty response body")

	// ErrSaveMeta is returned when the .meta sidecar cannot be written
	// after a successful body download (updated is still true).
	ErrSaveMeta = errors.New("save meta sidecar")

	// ErrBodyTooLarge is returned when the response body exceeds MaxBytes.
	ErrBodyTooLarge = errors.New("response body exceeds MaxBytes")
)

const (
	defaultConnTimeout = 5 * time.Second // TCP connect + TLS handshake
	defaultTimeout     = 5 * time.Minute // overall including body read
)

// Cacher fetches a URL to a local file, using ETag/Last-Modified to skip
// unchanged responses.
//
// Rate limiting — two independent gates, both checked before any HTTP:
//   - MaxAge: skips if the local file's mtime is within this duration.
//     Useful when the remote preserves meaningful timestamps (e.g. MaxMind
//     encodes the database release date as the tar entry mtime).
//   - FailureBackoff: skips if the last fetch failure was within this duration.
//     0 follows MaxAge; negative disables local failure backoff. A valid
//     Retry-After response always takes precedence.
//   - MinInterval: skips if Update was called within this duration (in-memory).
//     Guards against tight poll loops hammering a rate-limited API.
//
// Caching — ETag, Last-Modified, the last successful check time, and failure
// retry times are persisted to a <path>.meta sidecar file so conditional GETs
// and backoff survive restarts.
//
// Header — any values in Header are sent on every request. The stdlib
// http.Client strips Authorization, WWW-Authenticate, and Cookie on
// cross-host redirects; custom-named credential headers (X-API-Key,
// PRIVATE-TOKEN, …) are forwarded. If you set those, supply your own
// *http.Client with a CheckRedirect that strips them.
//
// MaxBytes — caps the response body. A hostile or compromised upstream
// (or a redirect target on another origin) can otherwise stream until the
// disk fills, since the overall Timeout still allows multi-GB transfers.
// 0 disables the cap.
type Cacher struct {
	URL            string
	Path           string
	MaxAge         time.Duration // 0 disables; skip HTTP if file mtime is within this
	FailureBackoff time.Duration // 0 follows MaxAge; <0 disables local failure backoff
	MinInterval    time.Duration // 0 disables; skip HTTP if last Update attempt was within this
	MaxBytes       int64         // 0 disables; cap on body bytes read per Update (defends against fill-disk)
	Header         http.Header   // headers sent on every request

	sf          singleflight.Group
	meta        Metadata
	lastChecked time.Time
	metaLoaded  bool
	client      *http.Client // set by New/NewWith; reuses connections across Update calls
}

// Metadata is the sidecar format persisted alongside the downloaded file;
// Update returns a snapshot of it.
type Metadata struct {
	ETag        string     `json:"etag,omitempty"`
	LastMod     string     `json:"last_modified,omitempty"`
	ContentType string     `json:"content_type,omitempty"`
	LastChecked *time.Time `json:"last_checked,omitempty"`
	LastFailure *time.Time `json:"last_failure,omitempty"`
	RetryAt     *time.Time `json:"retry_at,omitempty"`
}

// Outcome reports how an Update call resolved.
type Outcome int

const (
	// OutcomeUnknown is the zero value. Update never returns it; seeing it
	// means an unset outcome somewhere — an internal or developer error.
	OutcomeUnknown Outcome = iota
	// OutcomeSkip means a rate gate (MaxAge, FailureBackoff, RetryAt,
	// MinInterval) prevented any HTTP request.
	OutcomeSkip
	// OutcomeUnchanged means the server confirmed the cached copy (304).
	OutcomeUnchanged
	// OutcomeUpdated means new content was downloaded (200).
	OutcomeUpdated
)

func (o Outcome) String() string {
	switch o {
	case OutcomeUnknown:
		return "unknown"
	case OutcomeSkip:
		return "skip"
	case OutcomeUnchanged:
		return "unchanged"
	case OutcomeUpdated:
		return "updated"
	default:
		return "unknown"
	}
}

func (c *Cacher) metaPath() string { return c.Path + ".meta" }

// sweepOrphans removes <pattern> siblings untouched for olderThan: left
// by a process that died mid-download. A live writer's mtime keeps moving.
func sweepOrphans(pattern string, olderThan time.Duration) {
	matches, err := filepath.Glob(pattern)
	if err != nil {
		return
	}
	cutoff := time.Now().Add(-olderThan)
	for _, m := range matches {
		if info, statErr := os.Stat(m); statErr == nil && info.ModTime().Before(cutoff) {
			_ = os.Remove(m)
		}
	}
}

// BasicAuth returns an HTTP Basic Authorization header value.
func BasicAuth(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

// Bearer returns a Bearer Authorization header value.
func Bearer(token string) string {
	return "Bearer " + token
}

// safeURL returns c.URL with any userinfo (user:password@) stripped, so
// errors and logs don't leak credentials embedded in the URL. Falls back
// to "<unparseable URL>" rather than echoing the raw value if parsing
// fails (defensive — a URL we can't parse may itself be a credential).
func (c *Cacher) safeURL() string {
	u, err := url.Parse(c.URL)
	if err != nil {
		return "<unparseable URL>"
	}
	u.User = nil
	return u.String()
}

// loadMeta reads the validation metadata from the sidecar file. A missing sidecar is
// not an error (just means a full download next time); read or parse errors
// propagate so the caller can decide whether to abort or proceed.
func (c *Cacher) loadMeta() error {
	data, err := os.ReadFile(c.metaPath())
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	if err := json.Unmarshal(data, &c.meta); err != nil {
		return fmt.Errorf("parse %s: %w", c.metaPath(), err)
	}
	return nil
}

// saveMeta writes the validation metadata to the sidecar file atomically.
func (c *Cacher) saveMeta() error {
	data, err := json.Marshal(c.meta)
	if err != nil {
		return err
	}
	tmp := c.metaPath() + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, c.metaPath()); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// New creates a Cacher with a default *http.Client (5s connect, 5m overall).
// Equivalent to NewWith(url, path, nil). Header is read live on every request,
// so it may be set or modified after New.
func New(url, path string) *Cacher {
	return NewWith(url, path, nil)
}

// NewWith creates a Cacher backed by the given *http.Client; pass nil for
// defaults. The client is used as-is — its Timeout, Transport, Jar, and
// CheckRedirect are all the caller's responsibility.
func NewWith(url, path string, client *http.Client) *Cacher {
	if client == nil {
		client = &http.Client{
			Timeout: defaultTimeout,
			Transport: &http.Transport{
				DialContext:         (&net.Dialer{Timeout: defaultConnTimeout}).DialContext,
				TLSHandshakeTimeout: defaultConnTimeout,
			},
		}
	}
	return &Cacher{URL: url, Path: path, client: client}
}

// Update sends a conditional GET and writes new content to Path if the server
// responds with 200. Returns the outcome: whether a rate gate skipped the
// check (OutcomeSkip), the server confirmed the cached copy
// (OutcomeUnchanged), or new content was downloaded (OutcomeUpdated).
//
// MaxAge, FailureBackoff, and MinInterval are checked before making any HTTP request.
// ctx cancels the in-flight request and any blocking body read.
//
// Safe to call concurrently — concurrent callers share a single in-flight
// fetch (via singleflight) and all receive the same result.
func (c *Cacher) Update(ctx context.Context) (Outcome, Metadata, error) {
	v, _, _ := c.sf.Do("fetch", func() (any, error) {
		o, err := c.fetch(ctx)
		return resultOutcome{o, c.meta, err}, nil
	})
	r := v.(resultOutcome)
	return r.outcome, r.meta, r.err
}

// resultOutcome carries the inner fetch result through singleflight.
type resultOutcome struct {
	outcome Outcome
	meta    Metadata
	err     error
}

// fetch is the inner serialized work. singleflight ensures only one runs at
// a time, so the meta/lastChecked/metaLoaded fields don't need a mutex.
func (c *Cacher) fetch(ctx context.Context) (outcome Outcome, err error) {
	// Load sidecar once so conditional GETs and failure backoff work after a
	// process restart.
	if !c.metaLoaded {
		if err := c.loadMeta(); err != nil {
			return OutcomeSkip, err
		}
		c.metaLoaded = true
	}

	// MaxAge: file-mtime gate.
	if c.MaxAge > 0 {
		if info, statErr := os.Stat(c.Path); statErr == nil && time.Since(info.ModTime()) < c.MaxAge {
			return OutcomeSkip, nil
		}
	}
	// FailureBackoff: persisted failure gate. This prevents a stale file from
	// causing a tight retry loop against a rate-limited server.
	if c.meta.RetryAt != nil {
		if time.Now().Before(*c.meta.RetryAt) {
			return OutcomeSkip, nil
		}
	} else {
		failureBackoff := c.FailureBackoff
		if failureBackoff == 0 {
			failureBackoff = c.MaxAge
		}
		if failureBackoff > 0 && c.meta.LastFailure != nil && time.Since(*c.meta.LastFailure) < failureBackoff {
			return OutcomeSkip, nil
		}
	}

	// MinInterval: in-memory last-checked gate.
	if c.MinInterval > 0 && !c.lastChecked.IsZero() {
		if time.Since(c.lastChecked) < c.MinInterval {
			return OutcomeSkip, nil
		}
	}
	c.lastChecked = time.Now()
	var retryAt *time.Time
	defer func() {
		if err != nil {
			err = c.recordFailure(err, retryAt)
		}
	}()

	// Uniquely named temps installed by atomic rename: overlapping
	// downloads are harmless, and a dead process can never block a fetch.
	if err := os.MkdirAll(filepath.Dir(c.Path), 0o755); err != nil {
		return OutcomeSkip, err
	}
	tmpPattern := c.Path + ".tmp.*"
	sweepOrphans(tmpPattern, defaultTimeout)
	f, err := os.CreateTemp(filepath.Dir(c.Path), filepath.Base(c.Path)+".tmp.")
	if err != nil {
		return OutcomeSkip, err
	}
	tmp := f.Name()
	// Non-success paths must remove the temp file so it does not linger.
	defer func() {
		_ = f.Close()
		_ = os.Remove(tmp)
	}()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.URL, nil)
	if err != nil {
		return OutcomeSkip, err
	}

	if c.meta.ETag != "" {
		req.Header.Set("If-None-Match", c.meta.ETag)
	} else if c.meta.LastMod != "" {
		req.Header.Set("If-Modified-Since", c.meta.LastMod)
	}

	for k, vs := range c.Header {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}

	resp, err := c.client.Do(req)
	if err != nil {
		return OutcomeSkip, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotModified {
		now := time.Now()
		c.meta.LastChecked = &now
		c.meta.LastFailure = nil
		c.meta.RetryAt = nil
		if err := c.saveMeta(); err != nil {
			return OutcomeSkip, fmt.Errorf("%w for %s: %w", ErrSaveMeta, c.Path, err)
		}
		return OutcomeUnchanged, nil
	}
	if resp.StatusCode != http.StatusOK {
		retryAt = parseRetryAfter(resp.Header.Get("Retry-After"), time.Now())
		return OutcomeSkip, fmt.Errorf("%w %d fetching %s", ErrUnexpectedStatus, resp.StatusCode, c.safeURL())
	}

	body := io.Reader(resp.Body)
	if c.MaxBytes > 0 {
		// +1 so n>MaxBytes signals "exceeded" without an extra Read.
		body = io.LimitReader(resp.Body, c.MaxBytes+1)
	}
	n, err := io.Copy(f, body)
	if err != nil {
		return OutcomeSkip, err
	}
	if c.MaxBytes > 0 && n > c.MaxBytes {
		return OutcomeSkip, fmt.Errorf("%w (%d > %d) from %s", ErrBodyTooLarge, n, c.MaxBytes, c.safeURL())
	}
	if n == 0 {
		return OutcomeSkip, fmt.Errorf("%w from %s", ErrEmptyResponse, c.safeURL())
	}
	if err := os.Rename(tmp, c.Path); err != nil {
		return OutcomeSkip, err
	}

	if etag := resp.Header.Get("ETag"); etag != "" {
		c.meta.ETag = etag
	}
	if lm := resp.Header.Get("Last-Modified"); lm != "" {
		c.meta.LastMod = lm
	}
	if ct := resp.Header.Get("Content-Type"); ct != "" {
		c.meta.ContentType = ct
	}
	now := time.Now()
	c.meta.LastChecked = &now
	c.meta.LastFailure = nil
	c.meta.RetryAt = nil
	if err := c.saveMeta(); err != nil {
		return OutcomeUpdated, fmt.Errorf("%w for %s: %w", ErrSaveMeta, c.Path, err)
	}

	return OutcomeUpdated, nil
}

func (c *Cacher) recordFailure(err error, retryAt *time.Time) error {
	if errors.Is(err, context.Canceled) ||
		errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	now := time.Now()
	c.meta.LastFailure = &now
	c.meta.RetryAt = retryAt
	if saveErr := c.saveMeta(); saveErr != nil {
		return errors.Join(err, fmt.Errorf("%w for %s: %w", ErrSaveMeta, c.Path, saveErr))
	}
	return err
}

func parseRetryAfter(value string, now time.Time) *time.Time {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	if seconds, err := strconv.ParseInt(value, 10, 64); err == nil && seconds >= 0 {
		t := now.Add(time.Duration(seconds) * time.Second)
		return &t
	}
	if t, err := http.ParseTime(value); err == nil {
		return &t
	}
	return nil
}
