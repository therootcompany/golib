# net/ippolicy

`ippolicy` composes whitelist, blacklist-extra, and repository-backed prefix data into a fast policy
check. Sources expose lazy loading and explicit refresh; policy construction
does not start hidden refresh goroutines. The package never logs - every
refresh outcome is data the caller reads or receives.

## Quick start

```go
whitelist, err := iplist.NewIPList(ctx, iplist.IPListConfig{
    Source:   "allowed.csv",
    CacheDir: "/var/cache/app/iplist",
})
if err != nil {
    return err
}
defer whitelist.Stop()

blacklist, err := ippolicy.NewIPPrefixSet(
    ctx,
    "https://github.com/bitwire-it/ipblocklist.git",
    "/var/cache/app/ipblocklist",
    []string{"ipblocklist.txt"},
    ippolicy.DefaultPrefixSetRefreshInterval,
)
if err != nil {
    return err
}
defer blacklist.Stop()

policy := ippolicy.New(ctx, ippolicy.Config{
    Whitelist: whitelist,
    Blacklist: blacklist,
})
defer policy.Stop()

// The library does not log and registers no callbacks. Revalidate starts a
// refresh when one is due and hands you its Handle; read the snapshot with
// Current, and wait only if you mean to. A nil handle waits on nothing.
handle, err := policy.Revalidate(ctx)
if err != nil {
    slog.Warn("ip policy refresh failed", "err", err)
}
evaluator := policy.Current()
if status, err := handle.Wait(ctx); err != nil {
    slog.Warn("ip policy refresh failed", "err", err)
} else if status == cacheable.UpdateChanged {
    slog.Info("ip policy refreshed", "entries", blacklist.Current().Size())
}

switch evaluator.Evaluate(addr) {
case ippolicy.Blacklisted:
    // reject
case ippolicy.Whitelisted, ippolicy.Unlisted:
    // continue
}
```

`Policy` owns source loading and refresh coordination. `Evaluator` is the
immutable, read-only decision snapshot. `Load` returns the current snapshot
immediately; `handle.Wait(ctx)` is how a caller chooses to wait for the refresh
in flight. When refresh fails, the last-good evaluator is returned with the
error. `Stop` shuts down source and DNS refresh work.
Every source keeps its last-good snapshot after a failed update.

A nil whitelist produces an `Unlisted` policy and intentionally ignores
blacklists: without a whitelist there is no meaningful allow-list boundary.

## Observability

The package never logs, and it registers no callbacks. Every fact it used to log
is a return value or a getter:

| What happened | Where to read it |
| --- | --- |
| did this refresh move anything? | `status, err := handle.Wait(ctx)` - `skipped`, `unchanged`, `changed`, `unknown` |
| when it was loaded / is it stale | `Status()` - `LoadedAt`, `StaleAt`, `HasValue` |
| how big the current snapshot is | `policy.Current()`, `blacklist.Current().Size()` |
| which domain failed DNS, and what was kept | `errors.As(err, &resolveErr)` gives `ResolveError{Failures: []DomainFailure{Domain, Err, Kept}}` |
| the last cycle error of a domain set | `domainSet.LastError()` |

`Status()` is only about freshness: `Due` is what reads `LoadedAt`, `StaleAt`,
and `HasValue`. Everything about a *refresh* comes from its handle.

DNS failures are soft: the snapshot still publishes, and the joined per-domain
error comes back from the refresh.

A caller that wants the outcome of *every* refresh - including the ones the
background ticker starts - runs its own loop:

```go
func watch(ctx context.Context, logger *slog.Logger, ps *ippolicy.IPPrefixSet) {
    for {
        handle, err := ps.Revalidate(ctx)
        if err != nil {
            logger.Warn("prefix set refresh failed", "err", err)
        }
        status, err := handle.Wait(ctx)
        switch {
        case err != nil:
            var resolveErr *ippolicy.ResolveError
            if errors.As(err, &resolveErr) {
                for _, f := range resolveErr.Failures {
                    logger.Warn("dns resolve failed", "domain", f.Domain, "kept", f.Kept, "err", f.Err)
                }
            } else {
                logger.Warn("prefix set refresh failed", "err", err)
            }
        case status == cacheable.UpdateChanged:
            logger.Info("prefix set updated", "entries", ps.Current().Size())
        }
        select {
        case <-ctx.Done():
            return
        case <-time.After(ippolicy.DefaultPrefixSetRefreshInterval):
        }
    }
}
```
