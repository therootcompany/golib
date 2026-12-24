package csvx

import (
	"net/http/httptest"
	"testing"
)

func TestAcceptFormat(t *testing.T) {
	for _, tc := range []struct {
		accept, want string
	}{
		{"application/json", "json"},
		{"text/csv", "csv"},
		{"text/tab-separated-values", "tab"},
		{"application/x-ndjson", "jsonl"},
		{"*/*", "csv"},
		{"", "csv"},
		{"text/html", "csv"},
		{"application/json;q=0.5, text/csv", "csv"},
		{"text/csv;q=0.5, application/json", "json"},
	} {
		r := httptest.NewRequest("GET", "/x", nil)
		r.Header.Set("Accept", tc.accept)
		got, err := ResolveFormat(r)
		if err != nil || string(got) != tc.want {
			t.Errorf("Accept=%q → %q (err %v), want %q", tc.accept, got, err, tc.want)
		}
	}
}

func TestAcceptFormatDirect(t *testing.T) {
	got, err := acceptFormat("application/json")
	t.Logf("acceptFormat(application/json) = %q, %v", got, err)
	if string(got) != "json" {
		t.Fatalf("want json, got %q", got)
	}
}

func TestContentType(t *testing.T) {
	for _, tc := range []struct {
		format Format
		want   string
	}{
		// CSV declares the header row (csvx always writes it; CSV
		// headers are optional under RFC 4180). TSV is inherently
		// header-keyed, so it carries no parameter.
		{FormatCSV, "text/csv; header=present"},
		{FormatTSV, "text/tab-separated-values"},
		{FormatJSONL, "application/x-ndjson"},
		{FormatJSON, "application/json"},
	} {
		if got := ContentType(tc.format); got != tc.want {
			t.Errorf("ContentType(%q) = %q, want %q", tc.format, got, tc.want)
		}
	}
}

// A client that echoes the served Content-Type back as Accept must
// still resolve: acceptFormat strips the parameter before matching.
func TestAcceptFormatStripsContentTypeParams(t *testing.T) {
	got, err := acceptFormat("text/csv; header=present")
	if err != nil || string(got) != "csv" {
		t.Errorf("acceptFormat(text/csv; header=present) = %q (err %v), want csv", got, err)
	}
}
