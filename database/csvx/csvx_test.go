package csvx

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"uuid"
)

func TestUUIDRoundtrip(t *testing.T) {
	// Valid UUID
	u := UUID{Bytes: [16]byte(uuid.New()), Valid: true}

	// CSV roundtrip
	data, err := u.MarshalCSV()
	if err != nil {
		t.Fatalf("MarshalCSV: %v", err)
	}
	var u2 UUID
	if err := u2.UnmarshalCSV(data); err != nil {
		t.Fatalf("UnmarshalCSV: %v", err)
	}
	if u2.String() != u.String() {
		t.Fatalf("CSV roundtrip mismatch: %s != %s", u2.String(), u.String())
	}

	// Nil UUID
	var nilU UUID
	data, err = nilU.MarshalCSV()
	if err != nil {
		t.Fatalf("MarshalCSV nil: %v", err)
	}
	if string(data) != `\N` {
		t.Fatalf("expected \\N for invalid UUID, got %q", data)
	}
	var nilU2 UUID
	if err := nilU2.UnmarshalCSV(data); err != nil {
		t.Fatalf("UnmarshalCSV nil: %v", err)
	}
	if nilU2.Valid {
		t.Fatal("expected invalid after nil unmarshal")
	}

	// driver.Value roundtrip
	v, err := u.Value()
	if err != nil {
		t.Fatalf("Value: %v", err)
	}
	if s, ok := v.(string); !ok || s != u.String() {
		t.Fatalf("Value returned %T %v, want string %s", v, v, u.String())
	}

	// Scan from string
	var scanned UUID
	if err := scanned.Scan(u.String()); err != nil {
		t.Fatalf("Scan string: %v", err)
	}
	if scanned.String() != u.String() {
		t.Fatalf("Scan mismatch: %s != %s", scanned.String(), u.String())
	}

	// Scan from nil
	if err := scanned.Scan(nil); err != nil {
		t.Fatalf("Scan nil: %v", err)
	}
	if scanned.Valid {
		t.Fatal("expected invalid after Scan(nil)")
	}
}

func TestTextRoundtrip(t *testing.T) {
	tt := Text{String: "hello", Valid: true}

	data, err := tt.MarshalCSV()
	if err != nil {
		t.Fatalf("MarshalCSV: %v", err)
	}
	if string(data) != "hello" {
		t.Fatalf("MarshalCSV: got %q", data)
	}
	var tt2 Text
	if err := tt2.UnmarshalCSV(data); err != nil {
		t.Fatalf("UnmarshalCSV: %v", err)
	}
	if tt2.String != "hello" || !tt2.Valid {
		t.Fatalf("UnmarshalCSV: got %+v", tt2)
	}

	// Nil
	var nilT Text
	data, _ = nilT.MarshalCSV()
	if string(data) != `\N` {
		t.Fatalf("expected \\N for invalid Text, got %q", data)
	}

	// driver.Value
	v, _ := tt.Value()
	if v != "hello" {
		t.Fatalf("Value: got %v", v)
	}
}

func TestTimestampRoundtrip(t *testing.T) {
	now := time.Date(2025, 1, 15, 10, 30, 0, 0, time.UTC)
	ts := Timestamp{Time: now, Valid: true}

	data, err := ts.MarshalCSV()
	if err != nil {
		t.Fatalf("MarshalCSV: %v", err)
	}
	var ts2 Timestamp
	if err := ts2.UnmarshalCSV(data); err != nil {
		t.Fatalf("UnmarshalCSV: %v", err)
	}
	if !ts2.Time.Equal(now) {
		t.Fatalf("roundtrip: %s != %s", ts2.Time, now)
	}

	// driver.Value returns time.Time
	v, _ := ts.Value()
	if v != now {
		t.Fatalf("Value: got %T %v", v, v)
	}

	// Scan from time.Time
	var scanned Timestamp
	if err := scanned.Scan(now); err != nil {
		t.Fatalf("Scan time.Time: %v", err)
	}
	if !scanned.Time.Equal(now) || !scanned.Valid {
		t.Fatalf("Scan: got %+v", scanned)
	}
}

func TestTimestamptzRoundtrip(t *testing.T) {
	now := time.Date(2025, 6, 20, 14, 0, 0, 0, time.UTC)
	tz := Timestamptz{Time: now, Valid: true}

	data, err := tz.MarshalCSV()
	if err != nil {
		t.Fatalf("MarshalCSV: %v", err)
	}
	var tz2 Timestamptz
	if err := tz2.UnmarshalCSV(data); err != nil {
		t.Fatalf("UnmarshalCSV: %v", err)
	}
	if !tz2.Time.Equal(now) {
		t.Fatalf("roundtrip: %s != %s", tz2.Time, now)
	}
}

func TestDateRoundtrip(t *testing.T) {
	d := Date{Time: time.Date(2025, 3, 15, 0, 0, 0, 0, time.UTC), Valid: true}

	data, err := d.MarshalCSV()
	if err != nil {
		t.Fatalf("MarshalCSV: %v", err)
	}
	if string(data) != "2025-03-15" {
		t.Fatalf("MarshalCSV: got %q", data)
	}
	var d2 Date
	if err := d2.UnmarshalCSV(data); err != nil {
		t.Fatalf("UnmarshalCSV: %v", err)
	}
	if d2.Time.Day() != 15 || d2.Time.Month() != 3 || d2.Time.Year() != 2025 {
		t.Fatalf("UnmarshalCSV: got %s", d2.Time)
	}
}

func TestBoolRoundtrip(t *testing.T) {
	b := Bool{Bool: true, Valid: true}

	data, err := b.MarshalCSV()
	if err != nil {
		t.Fatalf("MarshalCSV: %v", err)
	}
	if string(data) != "true" {
		t.Fatalf("MarshalCSV: got %q", data)
	}
	var b2 Bool
	if err := b2.UnmarshalCSV(data); err != nil {
		t.Fatalf("UnmarshalCSV: %v", err)
	}
	if !b2.Bool || !b2.Valid {
		t.Fatalf("UnmarshalCSV: got %+v", b2)
	}

	// driver.Value
	v, _ := b.Value()
	if v != true {
		t.Fatalf("Value: got %v", v)
	}
}

func TestBoolishTimestamp(t *testing.T) {
	// True-like
	var v BoolishTimestamp
	if err := v.UnmarshalCSV([]byte("true")); err != nil {
		t.Fatalf("UnmarshalCSV: %v", err)
	}
	if !v.Valid || !v.Bool {
		t.Fatalf("expected valid+true, got %+v", v)
	}

	// False-like
	for _, falseish := range []string{"no", "0", "FALSE"} {
		if err := v.UnmarshalCSV([]byte(falseish)); err != nil {
			t.Fatalf("UnmarshalCSV(%q): %v", falseish, err)
		}
		if !v.Valid || v.Bool || v.Error != nil {
			t.Fatalf("%q: expected valid+false, got %+v", falseish, v)
		}
	}

	// An unrecognized word must not be treated as true: it is valid but
	// false with an error recorded. The Bool-family null words are sentinels
	// (covered by TestIsBoolNull), so use words outside that set.
	for _, word := range []string{"random", "disabled"} {
		if err := v.UnmarshalCSV([]byte(word)); err != nil {
			t.Fatalf("UnmarshalCSV(%q): %v", word, err)
		}
		if !v.Valid || v.Bool || v.Error == nil {
			t.Fatalf("%q: expected valid+false+error, got %+v", word, v)
		}
		if v.Raw() != word {
			t.Fatalf("%q: Raw() = %q, want the original word retained", word, v.Raw())
		}
	}

	// Empty / null sentinels: `\N` exact; word forms any case. The full
	// set is covered by TestIsBoolNull.
	for _, sent := range []string{"", "null", `\N`} {
		if err := v.UnmarshalCSV([]byte(sent)); err != nil {
			t.Fatalf("UnmarshalCSV(%q): %v", sent, err)
		}
		if v.Valid || v.Bool || v.Error != nil {
			t.Fatalf("%q: expected absent, got %+v", sent, v)
		}
	}

	// `\n` (lowercase) is NOT the PG sentinel: unrecognized, so valid +
	// false + error.
	if err := v.UnmarshalCSV([]byte(`\n`)); err != nil {
		t.Fatalf("UnmarshalCSV: %v", err)
	}
	if !v.Valid || v.Bool || v.Error == nil {
		t.Fatalf(`\n: expected valid+false+error, got %+v`, v)
	}

	// Empty
	if err := v.UnmarshalCSV([]byte("")); err != nil {
		t.Fatalf("UnmarshalCSV: %v", err)
	}
	if v.Valid {
		t.Fatal("expected invalid for empty")
	}

	// Timestamp
	if err := v.UnmarshalCSV([]byte("2025-01-15")); err != nil {
		t.Fatalf("UnmarshalCSV: %v", err)
	}
	if !v.Valid || !v.Bool || v.Timestamp.IsZero() {
		t.Fatalf("expected valid+true+timestamp, got %+v", v)
	}
}

func TestInt32Nullable(t *testing.T) {
	// Nullability contract: invalid <-> nil/empty/"null" across the
	// three formats.
	var z Int32
	if v, _ := z.Value(); v != nil {
		t.Fatalf("null Value: %v", v)
	}
	var zc Int32
	if err := zc.UnmarshalCSV(nil); err != nil || zc.Valid {
		t.Fatalf("null CSV: %+v %v", zc, err)
	}
	if jb, _ := z.MarshalJSON(); string(jb) != "null" {
		t.Fatalf("null JSON: %s", jb)
	}
	var zj Int32
	if err := json.Unmarshal([]byte("null"), &zj); err != nil || zj.Valid {
		t.Fatalf("null JSON parse: %+v %v", zj, err)
	}

	// Scan dispatch over the shapes drivers and CSV produce.
	for _, in := range []any{int32(7), int(7), int64(7), "7", []byte("7")} {
		var s Int32
		if err := s.Scan(in); err != nil || !s.Valid || s.Int32 != 7 {
			t.Fatalf("Scan(%v): %+v %v", in, s, err)
		}
	}
	var sn Int32
	if err := sn.Scan(nil); err != nil || sn.Valid {
		t.Fatalf("Scan(nil): %+v %v", sn, err)
	}

	// Out-of-range input is rejected, not truncated: the range check
	// (int64 case) and the bit size passed to ParseInt (string case)
	// are csvx behavior.
	var so Int32
	if err := so.Scan(int64(1) << 40); err == nil {
		t.Fatal("Scan int64 overflow: want error")
	}
	if err := so.Scan("99999999999"); err == nil {
		t.Fatal("Scan string overflow: want error")
	}
}

// TestInt16Int32StructRoundtrip exercises the path consumers actually
// use: csvx.Serialize/Parse picking up the CSV marshalers on a struct
// with Int16/Int32 fields, including nulls.
func TestInt16Int32StructRoundtrip(t *testing.T) {
	type row struct {
		Name    string
		Small   Int16
		Big     Int32
		Missing Int32
	}
	in := []row{
		{Name: "a", Small: Int16{Int16: -300, Valid: true}, Big: Int32{Int32: 70000, Valid: true}},
		{Name: "b", Big: Int32{Int32: 0, Valid: true}},
	}

	var buf bytes.Buffer
	if err := Serialize(&buf, in, "csv"); err != nil {
		t.Fatalf("Serialize: %v", err)
	}
	out, err := Parse[row](&buf, "csv")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(out) != len(in) {
		t.Fatalf("got %d rows, want %d", len(out), len(in))
	}
	for i := range in {
		if out[i] != in[i] {
			t.Fatalf("row %d: got %+v, want %+v", i, out[i], in[i])
		}
	}
}
