# [httpcache](https://github.com/therootcompany/golib/tree/main/net/httpcache)

Conditional HTTP GET to a local file. ETag / Last-Modified are persisted to a
`<path>.meta` sidecar so 304s survive process restarts.

- records `last_checked` in the sidecar on every successful check (200 or
  304)
- `Update` returns the outcome: `skip` (a gate blocked the request),
  `unchanged` (304), or `updated` (200)
- skips HTTP when the local file is newer than `MaxAge`
- backs off failed fetches for `FailureBackoff` (defaults to `MaxAge`)
- honors a valid server `Retry-After` response over local backoff
- skips HTTP when the last attempt was within `MinInterval` (in-memory)
- caps response bodies via `MaxBytes` (defends against fill-disk)
- safe to call `Update` concurrently, even across processes — installs
  are atomic, and a download killed mid-flight never blocks the next fetch

## Example

Fetch a blocklist; re-check periodically:

```go
c := httpcache.New(
    "https://example.com/blocklist.txt",
    "/srv/data/blocklist.txt",
)
c.MaxAge = time.Hour       // skip HTTP if file is < 1h old
// c.FailureBackoff = 30 * time.Minute // defaults to MaxAge
c.MaxBytes = 50 << 20      // 50 MiB cap

outcome, meta, err := c.Update(ctx)
if err != nil {
    log.Fatalf("fetch: %v", err)
}
log.Printf("content type: %s", meta.ContentType)
switch outcome {
case httpcache.OutcomeUpdated:
    log.Printf("blocklist refreshed")
case httpcache.OutcomeUnchanged:
    log.Printf("blocklist confirmed unchanged")
case httpcache.OutcomeSkip:
    log.Printf("blocklist check skipped (rate gate)")
default:
    log.Printf("blocklist check outcome unknown (bug)")
}
```

Pair with `*http.Client` if you need custom timeouts, transport, or a
`CheckRedirect` that strips non-standard credential headers (the stdlib
already strips `Authorization` / `Cookie` / `WWW-Authenticate` on
cross-host redirects):

```go
c := httpcache.NewWith(url, path, &http.Client{Timeout: 30 * time.Second})
c.Header = http.Header{"Authorization": []string{"Bearer " + token}}
```
