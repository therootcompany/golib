# http/middleware/reqlog

[![Go Reference](https://pkg.go.dev/badge/github.com/therootcompany/golib/http/middleware/reqlog.svg)](https://pkg.go.dev/github.com/therootcompany/golib/http/middleware/reqlog)

Request IDs and structured request logging for `net/http`, built on
`log/slog`. Independently versioned, like [`realip`](../realip).

## Usage

```go
import "github.com/therootcompany/golib/http/middleware/reqlog"

logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
red := reqlog.Redaction{
   Query: map[string]reqlog.Masker{
      "q":            reqlog.Allow,
      "limit":        reqlog.Allow,
      "access_token": reqlog.Keep(0, 4),  // ***cret
      "request_id":   reqlog.Keep(4, 0),  // 01HZ...
      "sig":          nil,                // gone
      "email":        func(v string) string { return "<redacted>" },
   },
   Path: reqlog.MaskPaths(reqlog.Keep(0, 4), "/rooms/{code}", "/auth/{email}"),
}

mw := middleware.WithMux(mux,
   realip.Trust([]net.IP{ /* router */ }),   // resolve the client first
   reqlog.RequestID(),                        // one ULID per request
   reqlog.Logger(logger, red),                // one record per request
   recoverPanics,
)
```

## API

| function | meaning |
|---|---|
| `RequestID()` | middleware: reuse the router's `X-Request-Id` when sane, else mint a ULID; echo it in the response |
| `RequestIDFromContext(r)` | the request ID, for handlers, error paths, and limiters |
| `Logger(logger, red)` | middleware: exactly one slog record per completed request |
| `Redaction` | logging policy as data: `Query` (map), `Path` (function) |
| `MaskPaths(keep, patterns...)` | builds a path masker from patterns |
| `Masker` | `func(value string) string`; nil means "redact everything" |
| `Allow`, `MaskAll`, `Keep(prefix, suffix)` | the built-in maskers |

One record per request - not a request entry and a response entry. The
record is written in a `defer`, so panics still produce a record (Recover
inside the chain writes the 500 first).

## Record schema

`request_id`, `method`, `path`, `query`, `status`, `response_bytes`,
`duration_ms`, `remote`, `proto`, `ua`, `content_length`. `response_bytes` is
what the handler wrote; `content_length` is the request's `Content-Length`.
Headers are never logged; `Authorization`
and `Cookie` never reach the record. Run `realip.Trust` before `Logger` so
`remote` is the client rather than the router.

## Redaction

One map of rules: **name -> Masker**. The `"*"` key is the fallback for every
name the map does not list.

```go
// Whitelist (the default): only what you name is logged.
Query: map[string]reqlog.Masker{"q": reqlog.Allow, "limit": reqlog.Allow}

// Blacklist: everything is logged except what you name.
Query: map[string]reqlog.Masker{"*": reqlog.Allow, "access_token": reqlog.Keep(0, 4)}

// Everything keeps its tail, except the signatures.
Query: map[string]reqlog.Masker{"*": reqlog.Keep(0, 4), "sig": nil}
```

No `"*"` key and no entry for a name means the whitelist default - mask
everything. A nil `Masker` also means mask everything.

The maskers:

```go
reqlog.Allow                       // log it as it is
reqlog.MaskAll                     // every character becomes '*' - what nil means
reqlog.Keep(4, 0)                  // head: 01HZ... (a ULID's head is its time)
reqlog.Keep(0, 4)                  // tail: ***cret (a token's tail tells events apart)
reqlog.Keep(2, 3)                  // both ends
func(v string) string { return "<redacted>" }   // anything you like
```

`Keep` masks everything between the two ends. Its behaviour, all of it:

- a negative `prefix` or `suffix` is a zero;
- `Keep(0, 0)` masks the whole value, exactly like nil;
- a rule that covers the whole value (`prefix+suffix >= len`) masks the whole
  value - a keep that keeps everything hides nothing, so a four-character
  value under `Keep(0, 4)` is not unmasked, it is gone;
- masking counts runes, so an accented character is one character;
- **there is no minimum mask length.** The mask is whatever is not kept, so a
  short value gets a thin mask: `Keep(0, 4)` on `"hello"` is `"*ello"`. If a
  policy needs a floor - never mask fewer than eight characters - write the
  Masker that says so:

```go
func keepTailWithAFloor(keep, minLength int) reqlog.Masker {
   return func(v string) string {
      if len([]rune(v)) < minLength {
         return reqlog.MaskAll(v)
      }
      return reqlog.Keep(0, keep)(v)
   }
}

Query: map[string]reqlog.Masker{"*": reqlog.Allow, "token": keepTailWithAFloor(4, 12)}
```

`/rooms/abc123?access_token=supersecret` logs as
`path=/rooms/**c123 query=access_token=*******cret`. Mask, never delete: the
surviving characters let a support agent correlate a ticket with a log line
without the log holding the secret. Query order and encoding are preserved, so
the logged query still reads like the request.

`Path` is a function you write. It gets the whole path and returns what
lands in the record. nil leaves the path alone - a path is the request's
identity, so it is not whitelisted the way query parameters are.

`reqlog.MaskPaths(keep, patterns...)` is the convenience builder for the common
shape: a pattern is a literal segment or a wildcard (`*` or `{name}`) matching
exactly one segment, and the wildcard segment is masked with `keep`. When your
secrets live somewhere else, write the function:

```go
Path: func(path string) string {
   if strings.HasPrefix(path, "/invite/") {
      return reqlog.MaskAll(path)
   }
   return path
}
```

## Stack order

These are ordinary `func(http.Handler) http.Handler` middlewares, so they go
straight into `middleware.WithMux`. The first middleware listed is the outermost;
put `RequestID` and `Logger` at the head of the list.

```go
import (
	"github.com/therootcompany/golib/http/middleware/v2"
	"github.com/therootcompany/golib/http/middleware/realip"
	"github.com/therootcompany/golib/http/middleware/reqlog"
)

m := middleware.WithMux(mux,
	realip.Trust(trustedProxies),  // remote is the client, not the proxy
	reqlog.RequestID(),            // one ULID per request
	reqlog.Logger(logger, red),    // one record per request, written on completion
	recoverPanics,                 // inside the logger
	blockScanners,                 // blocked requests still get a record
	compress,                      // the logger sees the bytes on the wire
)

m.HandleFunc("GET /rooms/{code}/documents", handleDocuments)
```

`With` appends, so anything added later sits inside everything already in the
chain: `m.With(compress)` puts the compressor below the logger.

Every rule has a symptom if you get it wrong.

| rule | why | what breaks if you do it the other way |
|---|---|---|
| Resolve the client IP before `Logger` | `remote` is whatever `RemoteAddr` holds when the record is written | `remote` is the proxy, not the client |
| `RequestID` before `Logger` | `Logger` reads the ID from the request it was handed; `RequestID` returns a new request carrying it | every record has an empty `request_id` |
| `Logger` before the panic recovery | the record is written in a `defer`, so a recovery inside the chain has already written the 500 to the recorder | panics are logged as 200 |
| `Logger` before anything that short-circuits (probe blockers, rate limiters, auth rejects) | those still call `next.ServeHTTP(rec, r)`, so the recorder sees the 4xx/5xx they return | blocked requests get no record at all |
| `Logger` before compression | the recorder counts what passes through it | `response_bytes` is the body before compression, not what went on the wire |
| `Logger` before the routes | route middleware only covers routes that exist | scans to unregistered paths are invisible |

`Logger` replaces the writer with a `statusRecorder` that forwards `Write`,
`WriteHeader`, and `Flush`. Middleware that adds interfaces to the writer, or
that handlers type-assert on, goes between the logger and the routes.

`response_bytes` is the size of the body as it passed through the logger, and
`content_length` is the request's `Content-Length`. Anything that parsed a text
log line needs a new parser: the record is structured, with `status`,
`response_bytes`, and `duration_ms` as numbers.

## Status

`RequestID`, `Logger`, `statusRecorder`, and redaction are implemented and
tested. ArthurID's `logRequests` and PaperOS's logger fork are superseded by
this module; replacing them is a follow-up.
