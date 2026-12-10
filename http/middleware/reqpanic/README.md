# http/middleware/reqpanic

[![Go Reference](https://pkg.go.dev/badge/github.com/therootcompany/golib/http/middleware/reqpanic.svg)](https://pkg.go.dev/github.com/therootcompany/golib/http/middleware/reqpanic)

Panic recovery for `net/http`: one structured log record with the stack, a
generic 500 to the client, and the panic never reaching the server.
Stdlib only (`log/slog`, `net/http`, `runtime/debug`).

## Usage

```go
import (
   "log/slog"
   "os"

   "github.com/therootcompany/golib/http/middleware/realip"
   "github.com/therootcompany/golib/http/middleware/reqlog"
   "github.com/therootcompany/golib/http/middleware/reqpanic"
   "github.com/therootcompany/golib/http/middleware/v2"
)

logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))

mw := middleware.WithMux(mux,
   realip.Trust(trusted),          // resolve the client first
   reqlog.RequestID(),             // one request ID per request
   reqlog.Logger(logger, red),     // one record per request
   reqpanic.Recover(logger),       // panics become 500s, logged with a stack
   // ... auth, rate limit, routes
)
```

## API

| function | meaning |
|---|---|
| `Recover(log)` | middleware: log the panic + stack, answer with a plain 500. `nil` log means `slog.Default()` |
| `RecoverWith(log, write)` | same, with the app's own error envelope |
| `WriteError` | `func(w, r, status, err)`; called only when no response header has been written yet |

`Recover` returns `func(http.Handler) http.Handler`, so it composes directly
with `middleware.WithMux` / `MiddlewareChain.Handle`.

## What the log record holds

`request_id` (read from the `X-Request-Id` response header), `method`, `path`,
`error`, `stack`, `status_sent`. The panic message and stack are logged, never
sent to the client.

## Stack traces

`runtime/debug.Stack()`. The runtime prints the 50 innermost and 50 outermost
frames and elides everything between them.

## `http.ErrAbortHandler`

`panic(http.ErrAbortHandler)` means "close the connection, answer nothing".
`Recover` re-raises it instead of logging a 500.

## Panics after the response has started

A handler that already called `WriteHeader` has its status on the wire. Those
panics are logged with `status_sent` set to what was sent, and the partial
response is left alone.

## Custom error envelope

```go
write := func(w http.ResponseWriter, r *http.Request, status int, err error) {
   w.Header().Set("Content-Type", "application/json")
   w.WriteHeader(status)
   json.NewEncoder(w).Encode(map[string]any{
      "error":       "Internal Server Error",
      "description": "the request could not be completed",
      "hint":        "quote the request ID when reporting this",
   })
}

mw := middleware.WithMux(mux, reqpanic.RecoverWith(logger, write))
```
