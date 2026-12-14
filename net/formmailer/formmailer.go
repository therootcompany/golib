// Package formmailer provides an HTTP handler that validates, rate-limits,
// and emails contact form submissions.
//
// Fields are declared as an ordered slice; each Field names the HTML input,
// the label for the email body, and the validation Kind. Exactly one Kind
// must be KindEmail — its value is used for Reply-To, Subject substitution,
// and the MX check.
//
// Typical setup — the caller owns listen, signals, and policy:
//
//	fm := &formmailer.FormMailer{
//	    SMTPHost:      "smtp.example.com:587",
//	    SMTPFrom:      "noreply@example.com",
//	    SMTPTo:        []string{"contact@example.com"},
//	    SMTPUser:      "noreply@example.com",
//	    SMTPPass:      os.Getenv("SMTP_PASS"),
//	    Subject:       "Contact from {.Email}",
//	    BlocklistRepo: "https://github.com/bitwire-it/ipblocklist.git",
//	    Fields: []formmailer.Field{
//	        {Label: "Name",    FormName: "input_1", Kind: formmailer.KindText},
//	        {Label: "Email",   FormName: "input_3", Kind: formmailer.KindEmail},
//	        {Label: "Message", FormName: "input_7", Kind: formmailer.KindMessage},
//	    },
//	    AllowedCountries: []string{"US", "CA"},
//	}
//	if err := fm.Prepare(ctx); err != nil {
//	    // Decide policy: exit, or log and serve degraded.
//	    log.Fatal(err)
//	}
//	defer fm.Close()
//
//	mux := http.NewServeMux()
//	mux.Handle("POST /contact", fm)
//	mux.Handle("GET /healthz", fm.Healthz())
//	log.Fatal(http.ListenAndServe(fm.ListenAddr, mux))
//
// Pass Blocklist/Geo directly to supply your own sources instead of the
// config-driven ones; Prepare uses them as-is and Close leaves them alone.
package formmailer

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/mail"
	"net/netip"
	"net/smtp"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/therootcompany/golib/net/geoip"
	"github.com/therootcompany/golib/net/ippolicy"
)

func log() *slog.Logger { return slog.Default().With("component", "formmailer") }

const (
	maxFormSize = 10 * 1024

	// Default per-Kind length caps; override with Field.MaxLen.
	maxEmailLength   = 254
	maxPhoneLength   = 20
	maxTextLength    = 200
	maxMessageLength = 4000

	defaultRPM         = 5
	defaultBurst       = 3
	defaultSMTPTimeout = 5 * time.Second
	defaultMXTimeout   = 2 * time.Second
	defaultRefresh     = 47 * time.Minute
	defaultGCInterval  = 24 // gc every N fetches (~daily at 47min cadence)

	limiterTTL        = 10 * time.Minute
	limiterSweepEvery = 1024 // sweep once every N handler invocations
)

var (
	ErrInvalidEmail    = errors.New("email address doesn't look like an email address")
	ErrInvalidMX       = errors.New("email address isn't deliverable")
	ErrInvalidPhone    = errors.New("phone number is not properly formatted")
	ErrContentTooLong  = errors.New("one or more field values was too long")
	ErrInvalidNewlines = errors.New("invalid use of newlines or carriage returns")
	ErrMissingRequired = errors.New("required field was empty")
	ErrNoEmailField    = errors.New("FormMailer.Fields must contain exactly one KindEmail field")

	phoneRe = regexp.MustCompile(`^[0-9+\-\(\) ]{7,20}$`)
)

// FieldKind picks validation rules and default length cap for a Field.
type FieldKind int

const (
	KindText    FieldKind = iota // default; length-capped text
	KindEmail                    // RFC 5321 parse + MX lookup
	KindPhone                    // phoneRe match
	KindMessage                  // long free text (body of the submission)
)

// Field declares one form input. Order is preserved in the email body.
type Field struct {
	Label    string    // shown in email body, e.g. "Name"
	FormName string    // HTML form field name, e.g. "input_1"
	Kind     FieldKind // validation rules + default MaxLen
	MaxLen   int       // 0 = default for Kind
	Required bool      // if true, empty value is rejected
}

func (f Field) maxLen() int {
	if f.MaxLen > 0 {
		return f.MaxLen
	}
	switch f.Kind {
	case KindEmail:
		return maxEmailLength
	case KindPhone:
		return maxPhoneLength
	case KindMessage:
		return maxMessageLength
	default:
		return maxTextLength
	}
}

// FormMailer is an http.Handler that validates and emails contact form
// submissions. It can be used as a composable handler (ServeHTTP) or as a
// self-contained server (Run).
//
// When used with Run, FormMailer sets up its own blocklist and GeoIP data
// sources using ippolicy and geoip. When used as a handler, callers pass in
// pre-built IPPrefixSet and GeoIPDB values via the Blacklist and Geo fields.
type FormMailer struct {
	// ListenAddr is the address to listen on when using Run. Zero uses ":3081".
	ListenAddr string

	// SMTP
	SMTPHost string
	SMTPFrom string
	SMTPTo   []string
	SMTPUser string
	SMTPPass string
	Subject  string // may contain {.Email}
	// LocalName is the hostname the client announces in EHLO. Zero uses
	// os.Hostname(). Matters for relay (port 25) where receivers may reject
	// EHLO names that don't reverse-resolve; on submission (587) it's
	// informational. NEVER the peer's name — that's TLS SNI / auth binding.
	LocalName string
	// TLSConfig overrides the StartTLS tls.Config. Zero uses
	// &tls.Config{ServerName: <host from SMTPHost>}. Set to supply a custom
	// root CA bundle, to disable verification (in tests), or to pin a cert.
	TLSConfig *tls.Config

	// SMTPTimeout bounds the entire connect+auth+send cycle. Zero uses 5s.
	SMTPTimeout time.Duration
	// MXTimeout bounds the per-submission MX lookup. Zero uses 2s.
	MXTimeout time.Duration

	// SuccessBody and ErrorBody are called per request and return the response
	// body sent to the client. Callers typically build them as closures that
	// re-read an HTML file each invocation (hot-reload) with a baked-in fallback
	// to a copy read at startup. ErrorBody output may contain {.Error} and
	// {.SupportEmail} placeholders.
	SuccessBody func() []byte
	ErrorBody   func() []byte
	ContentType string // inferred from a probe of SuccessBody() if empty

	// HiddenSupportValue replaces {.SupportEmail} in ErrorBody output when the
	// request should not learn the operator's real address — i.e. bot and
	// blacklist rejections. Legitimate validation errors see the real support
	// email. Zero value "" strips the placeholder entirely.
	HiddenSupportValue string

	// TrustedProxies — list of CIDRs whose X-Forwarded-For header we honor.
	// Empty means never trust XFF (use r.RemoteAddr as-is). Without this,
	// any client could forge their IP to bypass rate limiting, blacklist,
	// and country gating.
	TrustedProxies []netip.Prefix

	// Fields declares the form inputs in display order. Exactly one entry
	// must have Kind == KindEmail.
	Fields []Field

	// RPM and Burst control per-IP rate limiting. Zero uses defaults (5/3).
	RPM   int
	Burst int

	// --- Blocklist configuration (used by Run) ---

	// BlocklistRepo is the git URL of the blocklist repo (e.g. bitwire-it).
	// Zero means no blocklist check.
	BlocklistRepo string
	// BlocklistPaths are the paths within the repo to load as the inbound
	// cohort (e.g. "tables/inbound/single_ips.txt", "tables/inbound/networks.txt").
	// Zero defaults to the two standard bitwire-it paths.
	BlocklistPaths []string
	// CacheDir is the parent directory for cached data. Zero defaults to
	// ~/.cache.
	CacheDir string
	// RefreshInterval controls how often blocklists and GeoIP are reloaded.
	// Zero uses 47 minutes.
	RefreshInterval time.Duration
	// GCInterval controls explicit GC after blocklist fetches. 0 defaults
	// to 24 (once daily at 47min cadence). -1 disables explicit GC.
	GCInterval int

	// --- GeoIP configuration (used by Run) ---

	// GeoIPConfPath is the path to a GeoIP.conf file. Zero searches
	// ./GeoIP.conf and ~/.config/maxmind/GeoIP.conf. Its presence selects
	// download mode (formmailer owns the geoip-update loop); its absence
	// falls back to polling pre-existing archives.
	GeoIPConfPath string
	// GeoIPDir is the directory holding the GeoLite2 tarballs. Zero uses
	// ~/.cache/maxmind. Ignored when using programmatic setup.
	GeoIPDir string
	// GeoIPBaseURL overrides the MaxMind download base. Zero uses the
	// geoip.DownloadBase default. Library-level; not exposed on the CLI.
	GeoIPBaseURL string
	// GeoIPFreshDays gates downloads: skip HTTP when a local archive is
	// younger than N days. Zero uses 3. Maps to httpcache.Cacher.MaxAge;
	// a library-level option, rare to expose all the way up to the CLI.
	GeoIPFreshDays int
	// AllowedCountries — if non-nil, only requests from listed ISO codes are
	// accepted. Unknown country ("") is always allowed. Requires GeoIP to be
	// loaded.
	AllowedCountries []string

	// --- Programmatic sources (optional) ---

	// Blacklist — if set, Prepare uses it instead of building one from
	// BlocklistRepo. Close leaves it to the caller.
	Blacklist *ippolicy.IPPrefixSet
	// Geo — if set, Prepare uses it instead of selecting a GeoIP mode.
	// Close leaves it to the caller.
	Geo *geoip.GeoIPDB

	// --- Internal state ---

	emailIdx int // index into Fields of the KindEmail entry
	mu       sync.Mutex
	limiters map[string]*limiterEntry
	reqCount uint64

	// Prepared state (set by Prepare).
	blocklistSet   *ippolicy.IPPrefixSet
	geoDB          *geoip.GeoIPDB
	geoMode        string // "download", "poll", or "disabled"
	builtBlocklist bool   // blocklistSet was created by Prepare
	builtGeo       bool   // geoDB was created by Prepare
	ctx            context.Context
	cancel         context.CancelFunc
}

type limiterEntry struct {
	lim      *rate.Limiter
	lastUsed time.Time
}

func (fm *FormMailer) successBody() []byte {
	if fm.SuccessBody == nil {
		return nil
	}
	return fm.SuccessBody()
}

func (fm *FormMailer) errorBody() []byte {
	if fm.ErrorBody == nil {
		return nil
	}
	return fm.ErrorBody()
}

func (fm *FormMailer) contentType() string {
	if fm.ContentType != "" {
		return fm.ContentType
	}
	probe := fm.successBody()
	if bytes.Contains(probe[:min(512, len(probe))], []byte("<html")) {
		return "text/html; charset=utf-8"
	}
	if bytes.HasPrefix(bytes.TrimSpace(probe), []byte("{")) {
		return "application/json"
	}
	return "text/plain; charset=utf-8"
}

// Prepare validates the configuration, initializes the blocklist and GeoIP
// sources, and performs their first synchronous load. It never listens,
// prints, or handles signals: the caller decides what to serve and how.
//
// Source failures are returned (joined) rather than swallowed; a caller may
// log them and continue degraded, or exit. Exactly one KindEmail field is
// required; Prepare returns ErrNoEmailField otherwise. Prepare resolves
// GeoIPDir and the ListenAddr default on the struct for the caller to read.
//
// After Prepare, use the FormMailer as the contact handler and Healthz for
// readiness. Close cancels background revalidation and stops sources Prepare
// created; sources passed in via Blacklist/Geo are left to the caller.
func (fm *FormMailer) Prepare(ctx context.Context) error {
	// Set defaults.
	if fm.ListenAddr == "" {
		fm.ListenAddr = ":3081"
	}
	if fm.RefreshInterval == 0 {
		fm.RefreshInterval = defaultRefresh
	}
	if fm.GCInterval == 0 {
		fm.GCInterval = defaultGCInterval
	}
	if len(fm.BlocklistPaths) == 0 {
		fm.BlocklistPaths = []string{
			"tables/inbound/single_ips.txt",
			"tables/inbound/networks.txt",
		}
	}

	// Home directory for defaults.
	home, _ := os.UserHomeDir()
	if fm.CacheDir == "" && home != "" {
		fm.CacheDir = filepath.Join(home, ".cache")
	}

	// Validate the field layout once, up front.
	fm.limiters = make(map[string]*limiterEntry)
	fm.emailIdx = -1
	for i, f := range fm.Fields {
		if f.Kind == KindEmail {
			if fm.emailIdx >= 0 {
				return ErrNoEmailField
			}
			fm.emailIdx = i
		}
	}
	if fm.emailIdx < 0 {
		return ErrNoEmailField
	}

	fm.ctx, fm.cancel = context.WithCancel(ctx)

	var errs []error

	// Blocklist: programmatic source wins; otherwise build from the repo.
	if fm.Blacklist != nil {
		fm.blocklistSet = fm.Blacklist
	} else if fm.BlocklistRepo != "" {
		blocklistSet, err := ippolicy.NewIPPrefixSet(fm.ctx, fm.BlocklistRepo, filepath.Join(fm.CacheDir, "bitwire-it"), fm.BlocklistPaths, fm.RefreshInterval)
		if err != nil {
			errs = append(errs, fmt.Errorf("blocklist: %w", err))
		} else {
			fm.blocklistSet = blocklistSet
			fm.builtBlocklist = true
		}
	}

	// GeoIP: programmatic source wins; otherwise pick a mode from disk.
	// A present GeoIP.conf selects download mode (formmailer owns the
	// geoip-update loop via geoip.GeoIPDB); otherwise, if the archive dir
	// is already populated, poll it (an external job owns downloads). The
	// refresh interval is the cache layer's job; freshness gating is
	// httpcache's (Cacher.MaxAge == fresh-days).
	if fm.Geo != nil {
		fm.geoDB = fm.Geo
	} else {
		geoDir := filepath.Join(fm.CacheDir, "maxmind")
		if fm.GeoIPDir != "" {
			geoDir = fm.GeoIPDir
		}
		fm.GeoIPDir = geoDir

		confExists := fm.GeoIPConfPath != ""
		if confExists {
			if _, err := os.Stat(fm.GeoIPConfPath); err != nil {
				confExists = false
			}
		}
		if !confExists {
			for _, p := range geoip.DefaultConfPaths() {
				if _, err := os.Stat(p); err == nil {
					fm.GeoIPConfPath = p
					confExists = true
					break
				}
			}
		}

		switch {
		case confExists:
			fm.geoMode = "download"
			geoDB, ferr := geoip.NewGeoIPDB(fm.GeoIPConfPath)
			if ferr != nil {
				errs = append(errs, fmt.Errorf("geoip: %w", ferr))
			} else {
				geoDB.Dir = geoDir
				geoDB.BaseURL = fm.GeoIPBaseURL
				geoDB.FreshDays = fm.GeoIPFreshDays
				fm.geoDB = geoDB
				fm.builtGeo = true
			}
		case dirPopulated(geoDir):
			fm.geoMode = "poll"
			fm.geoDB = geoip.NewLocalGeoIPDB(geoDir)
			fm.builtGeo = true
		default:
			fm.geoMode = "disabled"
		}
	}

	// First synchronous load so the handler serves real data immediately.
	if fm.blocklistSet != nil {
		if _, err := fm.blocklistSet.Load(fm.ctx, true); err != nil {
			errs = append(errs, fmt.Errorf("blocklist load: %w", err))
		}
	}
	if fm.geoDB != nil {
		if _, err := fm.geoDB.Load(fm.ctx, true); err != nil {
			errs = append(errs, fmt.Errorf("geoip load: %w", err))
		}
	}

	return errors.Join(errs...)
}

// GeoIPMode returns the GeoIP source mode Prepare selected: "download",
// "poll", or "disabled". Empty before Prepare.
func (fm *FormMailer) GeoIPMode() string { return fm.geoMode }

// Close cancels the context given to Prepare and stops the sources Prepare
// created. Sources passed in via Blacklist/Geo are left to the caller.
func (fm *FormMailer) Close() error {
	if fm.cancel != nil {
		fm.cancel()
	}
	if fm.builtBlocklist && fm.blocklistSet != nil {
		fm.blocklistSet.Stop()
	}
	if fm.builtGeo && fm.geoDB != nil {
		fm.geoDB.Stop()
	}
	return nil
}

// dirPopulated reports whether dir holds any entries.
func dirPopulated(dir string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	return len(entries) > 0
}

// Healthz returns a handler that reports the load status of the configured
// sources. It answers 503 until every configured source has loaded.
func (fm *FormMailer) Healthz() http.Handler {
	blocklist := fm.blocklistSet
	geo := fm.geoDB
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		type dsStatus struct {
			Loaded   bool      `json:"loaded"`
			Size     int       `json:"size,omitzero"`
			LoadedAt time.Time `json:"loaded_at,omitzero"`
		}
		cohortStatus := func(v *ippolicy.IPPrefixSet) dsStatus {
			s := dsStatus{LoadedAt: v.Status().LoadedAt}
			if cur := v.Current(); cur != nil {
				s.Loaded, s.Size = true, cur.Size()
			}
			return s
		}

		status := make(map[string]dsStatus)
		if blocklist != nil {
			status["blocklist"] = cohortStatus(blocklist)
		}
		if geo != nil {
			s := dsStatus{LoadedAt: geo.Status().LoadedAt}
			if v := geo.Current(); v != nil {
				s.Loaded = true
			}
			status["geoip"] = s
		}

		ready := true
		if blocklist != nil && !status["blocklist"].Loaded {
			ready = false
		}
		if geo != nil && !status["geoip"].Loaded {
			ready = false
		}

		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		if !ready {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{
			"ready":     ready,
			"databases": status,
		})
	})
}

// ServeHTTP implements http.Handler. It validates, rate-limits, and emails
// contact form submissions. Callers wire it into their own mux at the
// contact endpoint (e.g. POST /contact).
func (fm *FormMailer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if fm.ctx == nil {
		log().Error("contact form not prepared")
		http.Error(w, "contact form not configured", http.StatusInternalServerError)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxFormSize)
	if err := r.ParseMultipartForm(maxFormSize); err != nil {
		http.Error(w, "form too large or invalid", http.StatusBadRequest)
		return
	}

	ipStr := fm.clientIP(r)
	ip, err := netip.ParseAddr(ipStr)
	if err != nil {
		fm.writeError(w, fmt.Errorf("malformed client IP"), true)
		return
	}

	// A request is an opportunity to revalidate. Revalidation runs in the
	// background, so the request always uses the newest completed snapshot.
	if fm.blocklistSet != nil {
		go func() {
			if _, err := fm.blocklistSet.Load(fm.ctx, false); err != nil && !errors.Is(err, context.Canceled) {
				log().Warn("blocklist refresh failed", "err", err)
			}
		}()
	}
	if fm.geoDB != nil {
		go func() {
			if _, err := fm.geoDB.Load(fm.ctx, false); err != nil && !errors.Is(err, context.Canceled) {
				log().Warn("geoip refresh failed", "err", err)
			}
		}()
	}

	// Prepare unified the sources into these fields.
	blacklist := fm.blocklistSet
	geo := fm.geoDB

	if blacklist != nil {
		if c := blacklist.Current(); c != nil && c.ContainsAddr(ip) {
			fm.writeError(w, fmt.Errorf("automated requests are not accepted"), false)
			return
		}
	}

	if fm.AllowedCountries != nil && geo != nil {
		if v := geo.Current(); v != nil {
			country := v.Lookup(ipStr).CountryISO
			if country != "" && !slices.Contains(fm.AllowedCountries, country) {
				fm.writeError(w,
					fmt.Errorf("submissions from your region are not accepted; please email us directly"), true)
				return
			}
		}
	}

	if !fm.allow(ipStr) {
		http.Error(w, "rate limit exceeded — please try again later", http.StatusTooManyRequests)
		return
	}

	values := make([]string, len(fm.Fields))
	for i, f := range fm.Fields {
		v := strings.TrimSpace(r.FormValue(f.FormName))
		if f.Kind == KindEmail {
			v = strings.ToLower(v)
		}
		values[i] = v
	}

	for i, f := range fm.Fields {
		v := values[i]
		if f.Required && v == "" {
			fm.writeError(w, fmt.Errorf("%w: %s", ErrMissingRequired, f.Label), true)
			return
		}
		if len(v) > f.maxLen() {
			fm.writeError(w, ErrContentTooLong, true)
			return
		}
		// Header-injection check: all fields except free-form message bodies.
		if f.Kind != KindMessage && strings.ContainsAny(v, "\r\n") {
			fm.writeError(w, ErrInvalidNewlines, true)
			return
		}
		switch f.Kind {
		case KindPhone:
			if err := validatePhone(v); err != nil {
				fm.writeError(w, err, true)
				return
			}
		case KindEmail:
			if err := fm.validateEmailAndMX(r.Context(), v); err != nil {
				fm.writeError(w, err, true)
				return
			}
		}
	}

	email := values[fm.emailIdx]

	attrs := make([]any, 0, 2*len(fm.Fields)+2)
	attrs = append(attrs, "ip", ipStr)
	for i, f := range fm.Fields {
		v := values[i]
		if len(v) > 100 {
			v = v[:100]
		}
		attrs = append(attrs, f.Label, v)
	}
	log().Info("contact form submission", attrs...)

	subject := strings.ReplaceAll(fm.Subject, "{.Email}", email)
	var body strings.Builder
	body.WriteString("New contact form submission:\n\n")
	for i, f := range fm.Fields {
		if f.Kind == KindMessage {
			fmt.Fprintf(&body, "%s:\n%s\n", f.Label, values[i])
			continue
		}
		fmt.Fprintf(&body, "%s: %s\n", f.Label, values[i])
	}
	msg := fmt.Appendf(nil,
		"To: %s\r\nFrom: %s\r\nReply-To: %s\r\nSubject: %s\r\n\r\n%s\r\n",
		strings.Join(fm.SMTPTo, ", "), fm.SMTPFrom, email, subject, body.String(),
	)

	if err := fm.sendMail(r.Context(), msg); err != nil {
		log().Error("contact form smtp error", "err", err)
		http.Error(w, "failed to send — please try again later", http.StatusInternalServerError)
		return
	}
	log().Info("contact form sent", "ip", ipStr, "from", email, "to", strings.Join(fm.SMTPTo, ","))

	w.Header().Set("Content-Type", fm.contentType())
	_, _ = w.Write(fm.successBody())
}

// sendMail dials SMTPHost with a bounded timeout and writes the message.
// Uses smtp.NewClient directly so the dial respects ctx; stdlib smtp.SendMail
// has no context plumbing.
func (fm *FormMailer) sendMail(ctx context.Context, msg []byte) error {
	timeout := fm.SMTPTimeout
	if timeout == 0 {
		timeout = defaultSMTPTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	d := net.Dialer{}
	conn, err := d.DialContext(ctx, "tcp", fm.SMTPHost)
	if err != nil {
		return fmt.Errorf("dial: %w", err)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	hostname, _, err := net.SplitHostPort(fm.SMTPHost)
	if err != nil {
		hostname = fm.SMTPHost
	}
	// NewClient sets the peer name used for AUTH binding and TLS SNI — that
	// must be the SMTP server's hostname. Hello() overrides the *client*
	// identity announced in EHLO; stdlib conflates these into one API but
	// they're semantically distinct.
	c, err := smtp.NewClient(conn, hostname)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("smtp client: %w", err)
	}
	defer func() { _ = c.Close() }()
	localName := fm.LocalName
	if localName == "" {
		if h, err := os.Hostname(); err == nil {
			localName = h
		} else {
			localName = "localhost"
		}
	}
	if err := c.Hello(localName); err != nil {
		return fmt.Errorf("ehlo: %w", err)
	}

	if ok, _ := c.Extension("STARTTLS"); ok {
		tlsCfg := fm.TLSConfig
		if tlsCfg == nil {
			tlsCfg = &tls.Config{ServerName: hostname}
		}
		if err := c.StartTLS(tlsCfg); err != nil {
			return fmt.Errorf("starttls: %w", err)
		}
	}
	if fm.SMTPUser != "" {
		auth := smtp.PlainAuth("", fm.SMTPUser, fm.SMTPPass, hostname)
		if err := c.Auth(auth); err != nil {
			return fmt.Errorf("auth: %w", err)
		}
	}
	if err := c.Mail(fm.SMTPFrom); err != nil {
		return fmt.Errorf("mail from: %w", err)
	}
	for _, to := range fm.SMTPTo {
		if err := c.Rcpt(to); err != nil {
			return fmt.Errorf("rcpt to %s: %w", to, err)
		}
	}
	wc, err := c.Data()
	if err != nil {
		return fmt.Errorf("data: %w", err)
	}
	if _, err := wc.Write(msg); err != nil {
		_ = wc.Close()
		return fmt.Errorf("write: %w", err)
	}
	if err := wc.Close(); err != nil {
		return fmt.Errorf("close data: %w", err)
	}
	return c.Quit()
}

func (fm *FormMailer) writeError(w http.ResponseWriter, err error, showSupport bool) {
	w.Header().Set("Content-Type", fm.contentType())
	w.WriteHeader(http.StatusBadRequest)
	support := fm.SMTPFrom
	if !showSupport {
		support = fm.HiddenSupportValue
	}
	b := bytes.ReplaceAll(fm.errorBody(), []byte("{.Error}"), []byte(err.Error()))
	b = bytes.ReplaceAll(b, []byte("{.SupportEmail}"), []byte(support))
	_, _ = w.Write(b)
}

func (fm *FormMailer) allow(ipStr string) bool {
	rpm := fm.RPM
	if rpm == 0 {
		rpm = defaultRPM
	}
	burst := fm.Burst
	if burst == 0 {
		burst = defaultBurst
	}

	now := time.Now()
	fm.mu.Lock()
	e, ok := fm.limiters[ipStr]
	if !ok {
		e = &limiterEntry{
			lim: rate.NewLimiter(rate.Every(time.Minute/time.Duration(rpm)), burst),
		}
		fm.limiters[ipStr] = e
	}
	e.lastUsed = now
	fm.reqCount++
	if fm.reqCount%limiterSweepEvery == 0 {
		for k, v := range fm.limiters {
			if now.Sub(v.lastUsed) > limiterTTL {
				delete(fm.limiters, k)
			}
		}
	}
	lim := e.lim
	fm.mu.Unlock()

	if !lim.Allow() {
		log().Warn("contact form rate limited", "ip", ipStr)
		return false
	}
	return true
}

func (fm *FormMailer) validateEmailAndMX(ctx context.Context, email string) error {
	if email == "" {
		return ErrInvalidEmail
	}
	if _, err := mail.ParseAddress(email); err != nil {
		return ErrInvalidEmail
	}
	_, domain, ok := strings.Cut(email, "@")
	if !ok {
		return ErrInvalidEmail
	}
	timeout := fm.MXTimeout
	if timeout == 0 {
		timeout = defaultMXTimeout
	}
	lookupCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if _, err := net.DefaultResolver.LookupMX(lookupCtx, domain); err != nil {
		return ErrInvalidMX
	}
	return nil
}

func validatePhone(phone string) error {
	if phone == "" {
		return nil
	}
	if !phoneRe.MatchString(phone) {
		return ErrInvalidPhone
	}
	return nil
}

// clientIP returns the originating IP. If the immediate peer (r.RemoteAddr)
// is inside TrustedProxies, the left-most X-Forwarded-For entry is used
// instead. Without TrustedProxies, XFF is ignored — otherwise any client
// could forge their address to bypass rate limits and geo gating.
func (fm *FormMailer) clientIP(r *http.Request) string {
	remote := r.RemoteAddr
	if host, _, err := net.SplitHostPort(remote); err == nil {
		remote = host
	}
	peer, err := netip.ParseAddr(remote)
	if err != nil {
		return remote
	}
	for _, cidr := range fm.TrustedProxies {
		if cidr.Contains(peer) {
			if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
				first, _, _ := strings.Cut(xff, ",")
				return strings.TrimSpace(first)
			}
			break
		}
	}
	return remote
}
