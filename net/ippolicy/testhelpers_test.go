package ippolicy

import (
	"context"

	"github.com/therootcompany/golib/net/ipcohort"
)

// loadAndWait revalidates, waits for the run this call started or the one
// already in flight, then returns the snapshot.
func loadAndWait(ctx context.Context, p *Policy) (*Evaluator, error) {
	handle, err := p.Revalidate(ctx)
	if err != nil {
		return p.lastGood(), err
	}
	if _, err := handle.Wait(ctx); err != nil {
		return p.lastGood(), err
	}
	return p.lastGood(), nil
}

func loadPrefixSet(ctx context.Context, ps *IPPrefixSet) (*ipcohort.Cohort, error) {
	handle, err := ps.Revalidate(ctx)
	if err != nil {
		return ps.Current(), err
	}
	if _, err := handle.Wait(ctx); err != nil {
		return ps.Current(), err
	}
	return ps.Current(), nil
}
