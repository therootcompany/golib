package ippolicy

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/therootcompany/golib/net/ipcohort"
	"github.com/therootcompany/golib/sync/cacheable"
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

func TestCachedCohortValidRequiresFiles(t *testing.T) {
	dir := t.TempDir()
	present := filepath.Join(dir, "present")
	if err := writeFile(present); err != nil {
		t.Fatal(err)
	}
	cohort, err := ipcohort.Parse([]string{"192.0.2.0/24"})
	if err != nil {
		t.Fatal(err)
	}

	if !cachedCohortValid(cacheable.UpdateUnchanged, cohort, []string{present}) {
		t.Fatal("fresh metadata and present files should use the cache")
	}
	if cachedCohortValid(cacheable.UpdateUnchanged, cohort, []string{present, filepath.Join(dir, "gone")}) {
		t.Fatal("missing data file must invalidate the cache")
	}
	if cachedCohortValid(cacheable.UpdateUnchanged, nil, []string{present}) {
		t.Fatal("nil cohort must not be used")
	}
	if cachedCohortValid(cacheable.UpdateChanged, cohort, []string{present}) {
		t.Fatal("updated repo must reload")
	}
}

func writeFile(path string) error {
	return os.WriteFile(path, nil, 0o600)
}
