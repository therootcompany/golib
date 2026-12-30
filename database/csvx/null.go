package csvx

import "strings"

// isBoolNull reports whether a human-edited cell means "not supplied":
// empty/whitespace-only, the exact PG dump sentinel `\N` (case-sensitive),
// or a case-insensitive match of null, \null, none, or unknown.
//
// Bool and BoolishTimestamp read such cells as absent. Free-text types
// must not reuse this set wholesale: most of these words are legitimate
// text values in non-boolean contexts.
// csvNullSentinel is the canonical CSV representation of null:
// the PostgreSQL dump sentinel, two bytes backslash-N. Nullable
// types MarshalCSV invalid values as this (never nil/empty, which
// would be indistinguishable from a present-but-empty cell) and
// accept it — plus a legacy empty cell — as invalid on UnmarshalCSV.
const csvNullSentinel = `\N`

// csvNullBytes is the shared backing for every null MarshalCSV; callers
// must not mutate the returned slice.
var csvNullBytes = []byte(csvNullSentinel)

func marshalCSVNull() ([]byte, error) { return csvNullBytes, nil }

func isCSVNull(data []byte) bool {
	return len(data) == 0 || string(data) == csvNullSentinel
}

func isBoolNull(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" || s == `\N` {
		return true
	}
	switch strings.ToLower(s) {
	case "null", `\null`, "none", "unknown":
		return true
	}
	return false
}
