package ippolicy

import (
	"net/netip"
	"os"
	"testing"
)

func TestPrefixSetContainsZeroValue(t *testing.T) {
	var ps IPPrefixSet
	// Zero-value must not panic — Contains self-initialises via CAS.
	if ps.Contains(netip.MustParseAddr("192.0.2.1")) {
		t.Fatal("zero-value IPPrefixSet must not contain an address")
	}
	// After first call the cohort should be non-nil.
	if ps.cohort.Load() == nil {
		t.Fatal("cohort should be non-nil after Contains")
	}
}

func writeFile(path string) error {
	return os.WriteFile(path, nil, 0o600)
}
