package formmailer

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// emailField satisfies Prepare's exactly-one-email-field requirement.
var emailField = []Field{
	{Label: "Email", FormName: "input_3", Kind: KindEmail},
}

// prepareWith prepares fm with a short-lived context. Source load failures
// are expected here (bogus sources); the assertions are about mode
// selection and validation, not load success.
func prepareWith(t *testing.T, fm *FormMailer) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = fm.Prepare(ctx)
	t.Cleanup(func() { _ = fm.Close() })
}

// TestPrepareGeoModeSelection sanity-checks the hybrid GeoIP mode selection:
//   - conf present            -> download mode
//   - conf absent + populated -> poll mode
//   - conf absent + empty dir -> disabled
func TestPrepareGeoModeSelection(t *testing.T) {
	t.Run("download", func(t *testing.T) {
		dir := t.TempDir()
		conf := filepath.Join(dir, "GeoIP.conf")
		if err := os.WriteFile(conf, []byte(
			"AccountID   123456\nLicenseKey  testkey\nEditionIDs  GeoLite2-City GeoLite2-ASN\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		// 500 server so the download fails fast; the mode is selected by
		// Prepare regardless of the load outcome.
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "nope", http.StatusInternalServerError)
		}))
		defer srv.Close()

		fm := &FormMailer{
			CacheDir:      dir,
			GeoIPConfPath: conf,
			GeoIPBaseURL:  srv.URL,
			SMTPHost:      "localhost:25",
			SMTPFrom:      "a@example.com",
			SMTPTo:        []string{"b@example.com"},
			Fields:        emailField,
		}
		prepareWith(t, fm)
		if got := fm.GeoIPMode(); got != "download" {
			t.Fatalf("GeoIPMode = %q, want download", got)
		}
	})

	t.Run("poll", func(t *testing.T) {
		// Point HOME at a temp dir so the default conf discovery can't find a
		// real ~/.config/maxmind/GeoIP.conf.
		home := t.TempDir()
		t.Setenv("HOME", home)

		archive := filepath.Join(t.TempDir(), "maxmind")
		if err := os.MkdirAll(archive, 0o755); err != nil {
			t.Fatal(err)
		}
		// Any entry makes the dir "populated" -> poll mode.
		if err := os.WriteFile(filepath.Join(archive, "keep"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}

		fm := &FormMailer{
			CacheDir: home,
			GeoIPDir: archive,
			SMTPHost: "localhost:25",
			SMTPFrom: "a@example.com",
			SMTPTo:   []string{"b@example.com"},
			Fields:   emailField,
		}
		prepareWith(t, fm)
		if got := fm.GeoIPMode(); got != "poll" {
			t.Fatalf("GeoIPMode = %q, want poll", got)
		}
	})

	t.Run("disabled", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		empty := filepath.Join(home, "maxmind")
		if err := os.MkdirAll(empty, 0o755); err != nil {
			t.Fatal(err)
		}

		fm := &FormMailer{
			CacheDir: home,
			GeoIPDir: empty,
			SMTPHost: "localhost:25",
			SMTPFrom: "a@example.com",
			SMTPTo:   []string{"b@example.com"},
			Fields:   emailField,
		}
		prepareWith(t, fm)
		if got := fm.GeoIPMode(); got != "disabled" {
			t.Fatalf("GeoIPMode = %q, want disabled", got)
		}
	})
}

// TestPrepareRequiresEmailField covers the validation Prepare owns now.
func TestPrepareRequiresEmailField(t *testing.T) {
	fm := &FormMailer{SMTPHost: "localhost:25"}
	if err := fm.Prepare(t.Context()); !errors.Is(err, ErrNoEmailField) {
		t.Fatalf("no email field: err = %v, want ErrNoEmailField", err)
	}

	two := &FormMailer{
		SMTPHost: "localhost:25",
		Fields: []Field{
			{Label: "Email", FormName: "input_3", Kind: KindEmail},
			{Label: "Also", FormName: "input_4", Kind: KindEmail},
		},
	}
	if err := two.Prepare(t.Context()); !errors.Is(err, ErrNoEmailField) {
		t.Fatalf("two email fields: err = %v, want ErrNoEmailField", err)
	}
}

// TestServeHTTPRequiresPrepare covers the not-prepared guard.
func TestServeHTTPRequiresPrepare(t *testing.T) {
	fm := &FormMailer{}
	rec := httptest.NewRecorder()
	fm.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/contact", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
}
