module github.com/therootcompany/golib/net/iplist

go 1.26.5

require (
	github.com/therootcompany/golib/https v0.9.0
	github.com/therootcompany/golib/io/transform/gsheet2csv v1.1.0
	github.com/therootcompany/golib/net/httpcache v0.6.0
	github.com/therootcompany/golib/sync/cacheable v0.1.0
)

require golang.org/x/sync v0.20.0 // indirect

replace github.com/therootcompany/golib/sync/cacheable => ../../sync/cacheable
