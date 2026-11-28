// Copyright 2026 AJ ONeal <aj@therootcompany.com> (https://therootcompany.com)
//
// To the extent possible under law, the author(s) has dedicated all copyright
// and related and neighboring rights to this software to the public domain
// worldwide. This software is distributed without any warranty.
//
// SPDX-License-Identifier: CC0-1.0

package reqpanic

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"runtime/debug"
	"strings"
)

// reqpanic turns a panic anywhere below it in the middleware chain into one
// structured log record and a 500. Chain order: RequestID -> Logger ->
// Recover -> routes. A panic after the response has started is logged with the
// status already sent; the partial response is left alone.

// requestIDHeader is the header reqlog.RequestID echoes.
const requestIDHeader = "X-Request-Id"

// WriteError renders the error response for a recovered panic. It is only
// called when no response header has been written yet.
type WriteError func(w http.ResponseWriter, r *http.Request, status int, err error)

// Recover logs the panic with a stack trace and answers with a plain 500.
// A nil log uses slog.Default().
//
//	mw := middleware.WithMux(mux, reqlog.RequestID(), reqlog.Logger(log, red), reqpanic.Recover(log))
func Recover(log *slog.Logger) func(http.Handler) http.Handler {
	return RecoverWith(log, nil)
}

// RecoverWith writes the error response with the app's own writer.
func RecoverWith(log *slog.Logger, write WriteError) func(http.Handler) http.Handler {
	if log == nil {
		log = slog.Default()
	}
	if write == nil {
		write = writePlainText
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rec := &statusRecorder{ResponseWriter: w}

			defer func() {
				panicked := recover()
				if panicked == nil {
					return
				}

				err := asError(panicked)

				// http.ErrAbortHandler means "close the connection, answer nothing".
				if errors.Is(err, http.ErrAbortHandler) {
					panic(panicked)
				}

				log.Error("panic",
					"request_id", requestID(w),
					"method", r.Method,
					"path", r.URL.Path,
					"error", err.Error(),
					"stack", string(debug.Stack()),
					"status_sent", rec.status,
				)

				// The status is already on the wire and cannot be replaced.
				if rec.status != 0 {
					return
				}

				write(w, r, http.StatusInternalServerError, err)
			}()

			next.ServeHTTP(rec, r)
		})
	}
}

// writePlainText is the default error response.
func writePlainText(w http.ResponseWriter, r *http.Request, status int, err error) {
	http.Error(w, http.StatusText(status), status)
}

// asError gives every panic value an error.
func asError(v any) error {
	if err, ok := v.(error); ok {
		return err
	}
	return fmt.Errorf("%v", v)
}

func requestID(w http.ResponseWriter) string {
	return strings.TrimSpace(w.Header().Get(requestIDHeader))
}

// statusRecorder captures the status code the handler actually sent. A handler
// that never calls WriteHeader sent 200 the moment it wrote a body.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	if s.status == 0 {
		s.status = code
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(b []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	return s.ResponseWriter.Write(b)
}

func (s *statusRecorder) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}
