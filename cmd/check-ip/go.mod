module github.com/therootcompany/golib/cmd/check-ip

go 1.26.5

require (
	github.com/therootcompany/golib/net/geoip v0.6.2
	github.com/therootcompany/golib/net/gitshallow v0.10.0
	github.com/therootcompany/golib/net/httpcache v0.6.0
	github.com/therootcompany/golib/net/ipcohort v0.9.0
	github.com/therootcompany/golib/sync/dataset v0.6.2
)

require (
	github.com/oschwald/geoip2-golang v1.13.0 // indirect
	github.com/oschwald/maxminddb-golang v1.13.0 // indirect
	github.com/therootcompany/golib/https v0.9.0 // indirect
	github.com/therootcompany/golib/sync/cacheable v0.1.0 // indirect
	golang.org/x/sync v0.20.0 // indirect
	golang.org/x/sys v0.45.0 // indirect
)

replace (
	github.com/therootcompany/golib/net/geoip => ../../net/geoip
	github.com/therootcompany/golib/net/gitshallow => ../../net/gitshallow
	github.com/therootcompany/golib/net/httpcache => ../../net/httpcache
	github.com/therootcompany/golib/sync/cacheable => ../../sync/cacheable
	github.com/therootcompany/golib/sync/dataset => ../../sync/dataset
)
