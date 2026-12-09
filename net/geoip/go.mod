module github.com/therootcompany/golib/net/geoip

go 1.26.5

require (
	github.com/oschwald/geoip2-golang v1.13.0
	github.com/therootcompany/golib/https v0.9.0
	github.com/therootcompany/golib/net/httpcache v0.6.0
	github.com/therootcompany/golib/sync/cacheable v0.1.0
)

require (
	github.com/oschwald/maxminddb-golang v1.13.0 // indirect
	golang.org/x/sync v0.20.0 // indirect
	golang.org/x/sys v0.45.0 // indirect
)

replace github.com/therootcompany/golib/sync/cacheable => ../../sync/cacheable

replace github.com/therootcompany/golib/net/httpcache => ../httpcache
