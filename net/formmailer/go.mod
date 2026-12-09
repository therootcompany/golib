module github.com/therootcompany/golib/net/formmailer

go 1.26.5

require (
	github.com/therootcompany/golib/net/geoip v0.6.2
	github.com/therootcompany/golib/net/ippolicy v0.10.0
	golang.org/x/time v0.15.0
)

require (
	github.com/miekg/dns v1.1.69 // indirect
	github.com/oschwald/geoip2-golang v1.13.0 // indirect
	github.com/oschwald/maxminddb-golang v1.13.0 // indirect
	github.com/therootcompany/golib/https v0.9.0 // indirect
	github.com/therootcompany/golib/io/transform/gsheet2csv v1.1.0 // indirect
	github.com/therootcompany/golib/net/dnsresolver v0.6.0 // indirect
	github.com/therootcompany/golib/net/gitshallow v0.10.0 // indirect
	github.com/therootcompany/golib/net/httpcache v0.6.0 // indirect
	github.com/therootcompany/golib/net/ipcohort v0.9.0 // indirect
	github.com/therootcompany/golib/net/iplist v0.9.3 // indirect
	github.com/therootcompany/golib/sync/cacheable v0.1.0 // indirect
	golang.org/x/mod v0.30.0 // indirect
	golang.org/x/net v0.47.0 // indirect
	golang.org/x/sync v0.20.0 // indirect
	golang.org/x/sys v0.45.0 // indirect
	golang.org/x/tools v0.39.0 // indirect
)

replace (
	github.com/therootcompany/golib/net/geoip => ../geoip
	github.com/therootcompany/golib/net/gitshallow => ../gitshallow
	github.com/therootcompany/golib/net/httpcache => ../httpcache
	github.com/therootcompany/golib/net/iplist => ../iplist
	github.com/therootcompany/golib/net/ippolicy => ../ippolicy
	github.com/therootcompany/golib/sync/cacheable => ../../sync/cacheable
)
