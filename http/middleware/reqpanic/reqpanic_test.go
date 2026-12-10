// Copyright 2026 AJ ONeal <aj@therootcompany.com> (https://therootcompany.com)
//
// To the extent possible under law, the author(s) has dedicated all copyright
// and related and neighboring rights to this software to the public domain
// worldwide. This software is distributed without any warranty.
//
// SPDX-License-Identifier: CC0-1.0

package reqpanic

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// newLog writes text records into buf.
func newLog(buf *bytes.Buffer) *slog.Logger {
	return slog.New(slog.NewTextHandler(buf, nil))
}

func TestRecoverWritesPlain500(t *testing.T) {
	var log bytes.Buffer
	handler := Recover(newLog(&log))(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic(errors.New("sql: connection string postgres://user:hunter2@db.internal"))
	}))

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/thing", nil))

	if rec.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusInternalServerError)
	}
	if body := rec.Body.String(); !strings.Contains(body, "Internal Server Error") {
		t.Errorf("body = %q, want the generic status text", body)
	}
	for _, leak := range []string{"hunter2", "db.internal", "postgres://"} {
		if strings.Contains(rec.Body.String(), leak) {
			t.Errorf("panic detail %q leaked to the client", leak)
		}
	}
}

func TestRecoverLogsThePanicOnce(t *testing.T) {
	var log bytes.Buffer
	handler := Recover(newLog(&log))(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic(errors.New("boom"))
	}))

	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/rooms/42/reservations", nil))

	got := log.String()
	for _, want := range []string{"level=ERROR", "msg=panic", "error=boom", "method=GET", "path=/rooms/42/reservations", "goroutine", "stack="} {
		if !strings.Contains(got, want) {
			t.Errorf("log record missing %q; got %q", want, got)
		}
	}
	if strings.Count(got, "msg=panic") != 1 {
		t.Errorf("expected exactly one panic record, got %q", got)
	}
}

func TestRecoverHandlesNonErrorPanics(t *testing.T) {
	var log bytes.Buffer
	handler := Recover(newLog(&log))(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic("boom")
	}))

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/thing", nil))

	if rec.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusInternalServerError)
	}
	if !strings.Contains(log.String(), "error=boom") {
		t.Errorf("non-error panic value not logged: %q", log.String())
	}
}

func TestRecoverLeavesNormalRequestsAlone(t *testing.T) {
	var log bytes.Buffer
	handler := Recover(newLog(&log))(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/thing", nil))

	if rec.Code != http.StatusNoContent {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusNoContent)
	}
	if log.Len() != 0 {
		t.Errorf("a request that did not panic wrote a log record: %q", log.String())
	}
}

// A panic after WriteHeader cannot change the status already sent.
func TestRecoverDoesNotTouchAStartedResponse(t *testing.T) {
	var log bytes.Buffer
	handler := Recover(newLog(&log))(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("first chunk"))
		panic(errors.New("stream broke"))
	}))

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/stream", nil))

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want %d (already sent)", rec.Code, http.StatusOK)
	}
	if rec.Body.String() != "first chunk" {
		t.Errorf("body = %q, want the partial response untouched", rec.Body.String())
	}
	if !strings.Contains(log.String(), "status_sent=200") {
		t.Errorf("log record missing the sent status: %q", log.String())
	}
}

func TestRecoverUsesTheAppErrorWriter(t *testing.T) {
	var log bytes.Buffer
	write := func(w http.ResponseWriter, r *http.Request, status int, err error) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error":       "Internal Server Error",
			"description": "something went wrong",
		})
	}
	handler := RecoverWith(newLog(&log), write)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic(errors.New("secret detail"))
	}))

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/thing", nil))

	if rec.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusInternalServerError)
	}
	var envelope map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("custom writer produced invalid JSON: %v", err)
	}
	if envelope["error"] != "Internal Server Error" {
		t.Errorf("envelope error = %v, want %q", envelope["error"], "Internal Server Error")
	}
	if strings.Contains(rec.Body.String(), "secret detail") {
		t.Errorf("the custom writer included the raw panic message")
	}
	if !strings.Contains(log.String(), `error="secret detail"`) {
		t.Errorf("the panic message is not in the log: %q", log.String())
	}
}

func TestRecoverCarriesTheRequestID(t *testing.T) {
	var log bytes.Buffer

	requestID := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Request-Id", "01HZYEXAMPLE000000000000AA")
			next.ServeHTTP(w, r)
		})
	}

	handler := Recover(newLog(&log))(requestID(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic(errors.New("boom"))
	})))

	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/api/thing", nil))

	if !strings.Contains(log.String(), "request_id=01HZYEXAMPLE000000000000AA") {
		t.Errorf("recovery record missing the request ID: %q", log.String())
	}
}

func TestRecoverCatchesPanicsInHandlersBelowIt(t *testing.T) {
	var log bytes.Buffer

	broken := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			panic(errors.New("middleware exploded"))
		})
	}

	handler := Recover(newLog(&log))(broken(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})))

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/thing", nil))

	if rec.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusInternalServerError)
	}
	if !strings.Contains(log.String(), `error="middleware exploded"`) {
		t.Errorf("inner middleware panic not logged: %q", log.String())
	}
}

func TestRecoverCatchesPanicsInDeferredCode(t *testing.T) {
	var log bytes.Buffer
	handler := Recover(newLog(&log))(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		defer func() {
			panic(errors.New("cleanup failed"))
		}()
		_, _ = w.Write([]byte("body"))
	}))

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/thing", nil))

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if !strings.Contains(log.String(), `error="cleanup failed"`) {
		t.Errorf("panic in a defer not logged: %q", log.String())
	}
}

func TestStatusRecorderKeepsFlush(t *testing.T) {
	var log bytes.Buffer
	handler := Recover(newLog(&log))(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("chunk"))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		} else {
			t.Error("statusRecorder dropped http.Flusher")
		}
	}))

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/stream", nil))

	if rec.Code != http.StatusOK || rec.Body.String() != "chunk" {
		t.Errorf("status = %d body = %q, want 200 and %q", rec.Code, rec.Body.String(), "chunk")
	}
	if log.Len() != 0 {
		t.Errorf("flush passthrough broke: %q", log.String())
	}
}

func TestRecoverWithNilLoggerUsesTheDefault(t *testing.T) {
	var log bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	defer slog.SetDefault(prev)

	handler := Recover(nil)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic(errors.New("boom"))
	}))

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/thing", nil))

	if rec.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusInternalServerError)
	}
	if !strings.Contains(log.String(), "error=boom") {
		t.Errorf("nil logger did not fall back to slog.Default(): %q", log.String())
	}
}

// The runtime elides everything between the 50 innermost and 50 outermost
// frames.
func TestRuntimeElidesADeepStack(t *testing.T) {
	// runtime/traceback.go: tracebackInnerFrames + tracebackOuterFrames.
	const tracebackFrames = 50 + 50
	var log bytes.Buffer

	var deep func(n int) int
	deep = func(n int) int {
		if n == 0 {
			panic(errors.New("bottom of the stack"))
		}
		return deep(n - 1)
	}

	handler := Recover(slog.New(slog.NewJSONHandler(&log, nil)))(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		deep(20000)
	}))
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/api/thing", nil))

	var rec map[string]any
	if err := json.Unmarshal(log.Bytes(), &rec); err != nil {
		t.Fatalf("log record is not JSON: %v", err)
	}
	stack, ok := rec["stack"].(string)
	if !ok {
		t.Fatal("log record has no stack attribute")
	}

	if !strings.Contains(stack, "frames elided") {
		t.Errorf("runtime did not elide the deep frames")
	}

	// Each frame is a function line followed by a tab-indented location line.
	frames := 0
	for line := range strings.SplitSeq(stack, "\n") {
		if line != "" && !strings.HasPrefix(line, "\t") &&
			!strings.HasPrefix(line, "goroutine ") &&
			!strings.HasPrefix(line, "created by ") &&
			!strings.HasPrefix(line, "...") {
			frames++
		}
	}
	if frames > tracebackFrames {
		t.Errorf("stack has %d frames, want at most %d", frames, tracebackFrames)
	}
	if !strings.Contains(stack, "ServeHTTP") {
		t.Errorf("stack missing the request frames")
	}
}

// ErrAbortHandler must pass through, not become a logged 500.
func TestRecoverReRaisesErrAbortHandler(t *testing.T) {
	var log bytes.Buffer
	handler := Recover(newLog(&log))(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic(http.ErrAbortHandler)
	}))

	var recovered any
	func() {
		defer func() { recovered = recover() }()
		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/api/thing", nil))
	}()

	if err, ok := recovered.(error); !ok || !errors.Is(err, http.ErrAbortHandler) {
		t.Errorf("ErrAbortHandler was swallowed, got %v", recovered)
	}
	if log.Len() != 0 {
		t.Errorf("ErrAbortHandler was logged as a panic: %q", log.String())
	}
}
