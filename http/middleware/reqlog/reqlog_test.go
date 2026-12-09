// Copyright 2026 AJ ONeal <aj@therootcompany.com> (https://therootcompany.com)
//
// To the extent possible under law, the author(s) has dedicated all copyright
// and related and neighboring rights to this software to the public domain
// worldwide. This software is distributed without any warranty.
//
// SPDX-License-Identifier: CC0-1.0

package reqlog

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/therootcompany/golib/3p/ulid/v2"
)

func TestRequestIDGeneratesULID(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/thing", nil)
	rec := httptest.NewRecorder()

	var got string
	handler := RequestID()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = RequestIDFromContext(r)
		w.Header().Set("X-Seen-Id", got)
	}))
	handler.ServeHTTP(rec, req)

	if got == "" {
		t.Fatal("no request ID in context")
	}
	if _, err := ulid.Parse(got); err != nil {
		t.Errorf("generated request ID %q is not a ULID: %v", got, err)
	}
	if rec.Header().Get("X-Request-Id") != got {
		t.Errorf("response header X-Request-Id = %q, want %q", rec.Header().Get("X-Request-Id"), got)
	}
}

func TestRequestIDReusesUpstreamID(t *testing.T) {
	cases := []struct {
		in   string
		want string // "" means the middleware must replace it with a fresh ULID
	}{
		{"01HZYEXAMPLE000000000000AA", "01HZYEXAMPLE000000000000AA"},
		{"a-real-token-from-the-router", "a-real-token-from-the-router"},
		{"", ""},                      // absent: generate
		{strings.Repeat("x", 65), ""}, // too long: replace
		{"bad\u0001token", ""},        // control characters: replace
	}

	for _, c := range cases {
		req := httptest.NewRequest(http.MethodGet, "/api/thing", nil)
		if c.in != "" {
			req.Header.Set("X-Request-Id", c.in)
		}
		rec := httptest.NewRecorder()

		var got string
		handler := RequestID()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			got = RequestIDFromContext(r)
		}))
		handler.ServeHTTP(rec, req)

		if c.want != "" && got != c.want {
			t.Errorf("upstream ID %q: got %q, want %q", c.in, got, c.want)
		}
		if c.want == "" {
			if _, err := ulid.Parse(got); err != nil {
				t.Errorf("upstream ID %q rejected but replacement %q is not a ULID: %v", c.in, got, err)
			}
		}
	}
}

func TestLoggerWritesOneRecordWithSchema(t *testing.T) {
	var out bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&out, nil))

	red := Redaction{
		Query: map[string]Masker{
			"q":            Allow,
			"limit":        Allow,
			"access_token": Keep(0, 4),
		},
		Path: MaskPaths(Keep(0, 4), "/rooms/*"),
	}

	handler := Logger(logger, red)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTeapot)
		w.Write([]byte("done"))
	}))

	req := httptest.NewRequest(http.MethodGet, "/rooms/abc123?access_token=secret&q=1", nil)
	req.Header.Set("User-Agent", "curl/8.5")
	req.Header.Set("Authorization", "Bearer supersecrettoken")
	handler.ServeHTTP(httptest.NewRecorder(), req)

	var record map[string]any
	if err := json.Unmarshal(out.Bytes(), &record); err != nil {
		t.Fatalf("logger output is not one JSON record: %v", err)
	}

	for _, key := range []string{"request_id", "method", "path", "query", "status", "response_bytes", "duration_ms", "remote", "proto", "ua", "content_length"} {
		if _, ok := record[key]; !ok {
			t.Errorf("log record missing %q", key)
		}
	}
	status, _ := record["status"].(float64)
	if int(status) != http.StatusTeapot {
		t.Errorf("status = %v, want %d", record["status"], http.StatusTeapot)
	}
	if record["path"] != "/rooms/**c123" {
		t.Errorf("path = %v, want the secret segment masked", record["path"])
	}
	if record["query"] != "access_token=**cret&q=1" {
		t.Errorf("query = %v, want the named rule applied and the allowed name in full", record["query"])
	}
	if strings.Contains(out.String(), "supersecrettoken") {
		t.Error("log record leaked an Authorization header value")
	}
}

func TestLoggerRecordsDuration(t *testing.T) {
	var out bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&out, nil))

	handler := Logger(logger, Redaction{})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(20 * time.Millisecond)
	}))
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/api/thing", nil))

	var record map[string]any
	if err := json.Unmarshal(out.Bytes(), &record); err != nil {
		t.Fatalf("logger output is not one JSON record: %v", err)
	}
	duration, _ := record["duration_ms"].(float64)
	if duration < 20 {
		t.Errorf("duration_ms = %v, want at least 20", duration)
	}
}

func TestDefaultIsAWhitelist(t *testing.T) {
	red := Redaction{}
	got := sanitizeQuery("q=hello&id=abc123", red)
	want := "q=*****&id=******"
	if got != want {
		t.Errorf("sanitizeQuery = %q, want %q: nothing is logged in full unless the policy names it", got, want)
	}

	// No Path policy: the path is the request's identity, so it is logged as it is.
	if got := redactedPath("/rooms/abc123", red); got != "/rooms/abc123" {
		t.Errorf("redactedPath = %q, want the path unchanged without a Path policy", got)
	}
}

func TestStarFallbackMakesItABlacklist(t *testing.T) {
	red := Redaction{
		Query: map[string]Masker{
			"*":            Allow,
			"access_token": nil, // nil = mask it all
		},
	}
	in := "q=hello&access_token=supersecret&page=2"
	want := "q=hello&access_token=***********&page=2"
	if got := sanitizeQuery(in, red); got != want {
		t.Errorf("sanitizeQuery = %q, want %q", got, want)
	}
}

func TestFallbackRuleAppliesToEveryUnlistedName(t *testing.T) {
	red := Redaction{
		Query: map[string]Masker{
			"*":   Keep(0, 4), // keep the tail of everything
			"sig": nil,        // except this, which is gone
		},
	}
	in := "token=abc12345&sig=abcdef&name=ajoneal"
	want := "token=****2345&sig=******&name=***neal"
	if got := sanitizeQuery(in, red); got != want {
		t.Errorf("sanitizeQuery = %q, want %q", got, want)
	}
}

func TestMaskersHeadTailBothAndCustom(t *testing.T) {
	red := Redaction{
		Query: map[string]Masker{
			"*":          Allow,
			"request_id": Keep(4, 0),
			"token":      Keep(0, 4),
			"trace":      Keep(2, 3),
			"pin":        nil,
			"email":      func(v string) string { return "<redacted>" },
		},
	}
	in := "request_id=01HZYEXTRA0000&token=abc12345&trace=supersecret&pin=abcd&email=aj@example.com&q=1"
	want := "request_id=01HZ**********&token=****2345&trace=su******ret&pin=****&email=<redacted>&q=1"
	if got := sanitizeQuery(in, red); got != want {
		t.Errorf("sanitizeQuery = %q, want %q", got, want)
	}
}

func TestAKeepRuleCoveringTheWholeValueMasksItEntirely(t *testing.T) {
	red := Redaction{Query: map[string]Masker{"*": Allow}}

	red.Query["pin"] = Keep(3, 3)
	if got := sanitizeQuery("pin=abcd", red); got != "pin=****" {
		t.Errorf("sanitizeQuery = %q, want the whole value masked", got)
	}

	red.Query["pin"] = Keep(200, 200)
	if got := sanitizeQuery("pin=ab", red); got != "pin=**" {
		t.Errorf("sanitizeQuery = %q, want the whole value masked", got)
	}
}

func TestQueryWithoutAValueIsLeftAlone(t *testing.T) {
	red := Redaction{Query: map[string]Masker{"*": Allow, "access_token": nil}}
	in := "access_token&access_token=&q=1"
	if got := sanitizeQuery(in, red); got != in {
		t.Errorf("sanitizeQuery = %q, want %q: there is no value to mask", got, in)
	}
}

func TestRepeatedAndEncodedParametersAreMaskedInPlace(t *testing.T) {
	red := Redaction{
		Query: map[string]Masker{"*": Allow, "code": Keep(0, 4)},
	}
	in := "code=a%2Fb%2Fc%2Fd&code=xyz&sort=asc"
	want := "code=*********%2Fd&code=***&sort=asc"
	if got := sanitizeQuery(in, red); got != want {
		t.Errorf("sanitizeQuery = %q, want %q", got, want)
	}
}

func TestMaskPathsMasksTheWildcardSegment(t *testing.T) {
	red := Redaction{
		Path: MaskPaths(Keep(0, 4), "/rooms/*", "/auth/{email}"),
	}
	cases := []struct {
		in   string
		want string
	}{
		{"/rooms/abc123", "/rooms/**c123"},
		{"/rooms/abc123/messages", "/rooms/**c123/messages"},
		{"/auth/aj@example.com", "/auth/**********.com"},
		{"/api/thing", "/api/thing"},
		{"/rooms/", "/rooms/"}, // no secret segment present
		{"/auth/", "/auth/"},
	}
	for _, c := range cases {
		if got := red.Path(c.in); got != c.want {
			t.Errorf("Path(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestKeepEdgeCases(t *testing.T) {
	cases := []struct {
		prefix, suffix int
		in, want       string
	}{
		{0, 0, "hello", "*****"},   // nothing kept: the value is gone
		{0, 4, "abcd", "****"},     // the keep covers the whole value
		{0, 4, "hello", "*ello"},   // thin mask: one star, four kept
		{3, 3, "abcdef", "******"}, // covers all six
		{0, 4, "12345678", "****5678"},
		{-1, 4, "hello", "*ello"}, // a negative is a zero
		{0, 2, "naïve", "***ve"},  // runes, not bytes
		{0, 4, "", ""},            // nothing to mask
	}
	for _, c := range cases {
		if got := Keep(c.prefix, c.suffix)(c.in); got != c.want {
			t.Errorf("Keep(%d, %d)(%q) = %q, want %q", c.prefix, c.suffix, c.in, got, c.want)
		}
	}
}

func TestACustomMaskerCanEnforceAMinimumMask(t *testing.T) {
	// Keep() has no floor; the policy that needs one writes it.
	minMask := func(keep, minLength int) Masker {
		return func(value string) string {
			if len([]rune(value)) < minLength {
				return MaskAll(value)
			}
			return Keep(0, keep)(value)
		}
	}

	red := Redaction{
		Query: map[string]Masker{
			"*":     Allow,
			"token": minMask(4, 12),
		},
	}
	in := "token=short&token=longerthanminimum&q=1"
	want := "token=*****&token=*************imum&q=1"
	if got := sanitizeQuery(in, red); got != want {
		t.Errorf("sanitizeQuery = %q, want %q", got, want)
	}
}

func TestAPathPolicyIsJustAFunction(t *testing.T) {
	red := Redaction{
		Path: func(path string) string {
			if strings.HasPrefix(path, "/invite/") {
				return MaskAll(path)
			}
			return path
		},
	}

	if got := redactedPath("/invite/abc123def", red); got != MaskAll("/invite/abc123def") {
		t.Errorf("redactedPath = %q, want the whole path masked", got)
	}
	if got := redactedPath("/documents/12", red); got != "/documents/12" {
		t.Errorf("redactedPath = %q, want it unchanged", got)
	}
}

func TestMaskPathsWithoutAKeepRuleMasksTheSegmentEntirely(t *testing.T) {
	mask := MaskPaths(nil, "/rooms/*")
	if got := mask("/rooms/abc123"); got != "/rooms/******" {
		t.Errorf("MaskPaths = %q, want the segment masked entirely", got)
	}
}

func TestLoggerRecordsResponseBytes(t *testing.T) {
	recordFor := func(handler http.HandlerFunc) map[string]any {
		var out bytes.Buffer
		allowAll := Redaction{Query: map[string]Masker{"*": Allow}}
		wrapped := Logger(slog.New(slog.NewJSONHandler(&out, nil)), allowAll)(handler)
		wrapped.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/api/thing", nil))

		var record map[string]any
		if err := json.Unmarshal(out.Bytes(), &record); err != nil {
			t.Fatalf("logger output is not one JSON record: %v", err)
		}
		return record
	}

	body := recordFor(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("hel"))
		w.Write([]byte("lo"))
	})
	if body["response_bytes"] != float64(5) {
		t.Errorf("response_bytes = %v, want 5 (both writes counted)", body["response_bytes"])
	}

	empty := recordFor(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	if empty["response_bytes"] != float64(0) {
		t.Errorf("response_bytes = %v, want 0 for a bodyless response", empty["response_bytes"])
	}
}

func TestLoggerMustRunOutsideThePanicRecovery(t *testing.T) {
	recoverPanics := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer func() {
				if recover() != nil {
					http.Error(w, "internal server error", http.StatusInternalServerError)
				}
			}()
			next.ServeHTTP(w, r)
		})
	}
	boom := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { panic("boom") })

	statusOf := func(handler http.Handler, out *bytes.Buffer) int {
		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/api/thing", nil))
		var record map[string]any
		if err := json.Unmarshal(out.Bytes(), &record); err != nil {
			return 0
		}
		code, _ := record["status"].(float64)
		return int(code)
	}

	var out bytes.Buffer
	if got := statusOf(Logger(slog.New(slog.NewJSONHandler(&out, nil)), Redaction{})(recoverPanics(boom)), &out); got != http.StatusInternalServerError {
		t.Errorf("Logger outside the recovery: status = %d, want 500", got)
	}

	out.Reset()
	if got := statusOf(recoverPanics(Logger(slog.New(slog.NewJSONHandler(&out, nil)), Redaction{})(boom)), &out); got != http.StatusOK {
		t.Errorf("Logger inside the recovery: status = %d, want 200 - this is the symptom to avoid", got)
	}
}

func TestLoggerMustRunOutsideAnythingThatShortCircuits(t *testing.T) {
	blockProbes := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/.env" {
				http.Error(w, "not found", http.StatusNotFound)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })

	var out bytes.Buffer
	blockProbes(Logger(slog.New(slog.NewJSONHandler(&out, nil)), Redaction{})(ok)).
		ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/.env", nil))
	if out.Len() > 0 {
		t.Errorf("logger inside the blocker produced %d bytes; a blocked request never reaches it", out.Len())
	}

	out.Reset()
	Logger(slog.New(slog.NewJSONHandler(&out, nil)), Redaction{})(blockProbes(ok)).
		ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/.env", nil))
	if out.Len() == 0 {
		t.Error("logger outside the blocker should still record a blocked request")
	}
}

func TestResponseBytesAreMeasuredWhereTheLoggerSits(t *testing.T) {
	// A stand-in for any middleware that wraps the ResponseWriter.
	compress := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gz := gzip.NewWriter(w)
			defer gz.Close()
			next.ServeHTTP(&compressingWriter{w: gz}, r)
		})
	}

	big := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(strings.Repeat("a", 5000)))
	})

	var out bytes.Buffer

	Logger(slog.New(slog.NewJSONHandler(&out, nil)), Redaction{})(compress(big)).
		ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/big", nil))
	wire := bytesField(&out)

	out.Reset()
	compress(Logger(slog.New(slog.NewJSONHandler(&out, nil)), Redaction{})(big)).
		ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/big", nil))
	body := bytesField(&out)

	if body != 5000 {
		t.Errorf("logger inside the compressor: response_bytes = %d, want the 5000-byte body", body)
	}
	if wire >= 5000 || wire <= 0 {
		t.Errorf("logger outside the compressor: response_bytes = %d, want the compressed size (< 5000)", wire)
	}
}

// bytesField reads response_bytes out of a JSON record written to buf.
func bytesField(buf *bytes.Buffer) int {
	var record map[string]any
	if err := json.Unmarshal(buf.Bytes(), &record); err != nil {
		return 0
	}
	n, _ := record["response_bytes"].(float64)
	return int(n)
}

// compressingWriter is the wrapped writer the test middleware passes down.
type compressingWriter struct {
	w io.Writer
}

func (c *compressingWriter) Header() http.Header         { return http.Header{} }
func (c *compressingWriter) WriteHeader(int)             {}
func (c *compressingWriter) Write(b []byte) (int, error) { return c.w.Write(b) }
func (c *compressingWriter) Flush()                      {}

func TestRequestIDMustRunBeforeLogger(t *testing.T) {
	noop := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})

	var wrong bytes.Buffer
	Logger(slog.New(slog.NewJSONHandler(&wrong, nil)), Redaction{})(RequestID()(noop)).
		ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/api/thing", nil))
	if id := requestIDField(&wrong); id != "" {
		t.Errorf("Logger inside RequestID: request_id = %q, want empty - the symptom to avoid", id)
	}

	var right bytes.Buffer
	RequestID()(Logger(slog.New(slog.NewJSONHandler(&right, nil)), Redaction{})(noop)).
		ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/api/thing", nil))
	if id := requestIDField(&right); id == "" {
		t.Error("Logger outside RequestID: request_id is empty; the ID must be set before the record is written")
	}
}

func requestIDField(buf *bytes.Buffer) string {
	var record map[string]any
	if err := json.Unmarshal(buf.Bytes(), &record); err != nil {
		return ""
	}
	id, _ := record["request_id"].(string)
	return id
}
