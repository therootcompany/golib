package csvx

import "testing"

func TestNullableMarshalCSVNullIsBackslashN(t *testing.T) {
	types := []struct {
		name      string
		marshal   func() ([]byte, error)
		unmarshal func([]byte) error
	}{
		{"Int64", func() ([]byte, error) { return Int64{}.MarshalCSV() }, func(b []byte) error { var v Int64; return v.UnmarshalCSV(b) }},
		{"Float64", func() ([]byte, error) { return Float64{}.MarshalCSV() }, func(b []byte) error { var v Float64; return v.UnmarshalCSV(b) }},
		{"Int32", func() ([]byte, error) { return Int32{}.MarshalCSV() }, func(b []byte) error { var v Int32; return v.UnmarshalCSV(b) }},
		{"Int16", func() ([]byte, error) { return Int16{}.MarshalCSV() }, func(b []byte) error { var v Int16; return v.UnmarshalCSV(b) }},
		{"Bool", func() ([]byte, error) { return Bool{}.MarshalCSV() }, func(b []byte) error { var v Bool; return v.UnmarshalCSV(b) }},
		{"Text", func() ([]byte, error) { return Text{}.MarshalCSV() }, func(b []byte) error { var v Text; return v.UnmarshalCSV(b) }},
		{"Timestamp", func() ([]byte, error) { return Timestamp{}.MarshalCSV() }, func(b []byte) error { var v Timestamp; return v.UnmarshalCSV(b) }},
		{"UUID", func() ([]byte, error) { return UUID{}.MarshalCSV() }, func(b []byte) error { var v UUID; return v.UnmarshalCSV(b) }},
	}
	for _, tt := range types {
		t.Run(tt.name, func(t *testing.T) {
			data, err := tt.marshal()
			if err != nil {
				t.Fatalf("MarshalCSV: %v", err)
			}
			if string(data) != `\N` {
				t.Fatalf("invalid MarshalCSV = %q, want \\N", data)
			}
			if err := tt.unmarshal(data); err != nil {
				t.Fatalf("UnmarshalCSV(\\N): %v", err)
			}
			// Legacy empty cells still read as invalid.
			if err := tt.unmarshal(nil); err != nil {
				t.Fatalf("UnmarshalCSV(empty): %v", err)
			}
		})
	}
}

func TestInt64ValidRoundtrip(t *testing.T) {
	data, err := Int64{Int64: 258156, Valid: true}.MarshalCSV()
	if err != nil || string(data) != "258156" {
		t.Fatalf("MarshalCSV = %q, %v", data, err)
	}
	var v Int64
	if err := v.UnmarshalCSV(data); err != nil || v.Int64 != 258156 || !v.Valid {
		t.Fatalf("UnmarshalCSV = %+v, %v", v, err)
	}
}
