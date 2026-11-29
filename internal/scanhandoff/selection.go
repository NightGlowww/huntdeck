package scanhandoff

import (
	"context"
	"errors"

	"github.com/mdpsec/huntdeck/internal/store"
)

// ErrSelectionUnavailable is distinct from a globally empty backlog. An
// explicit selection never becomes permission to send other candidates.
var ErrSelectionUnavailable = errors.New("no selected targets are available to hand over")

// CandidateLimit is shared with the preview so its count describes the batch
// that would actually be sent. Named targets retain the CLI's wider batch cap;
// the name filter is applied in SQL before that cap.
func CandidateLimit(cfg store.ScanConfig, selection store.ScanSelection) int {
	if len(selection.Targets) > 0 {
		return store.MaxScanSelectionTargets
	}
	perTask := cfg.PerTask
	if perTask <= 0 {
		perTask = 50
	}
	return min(perTask*4, store.MaxScanSelectionTargets)
}

// currentBatch only narrows the initial batch. This check comes after the
// external opinion and immediately before CreateTask, so changed eligibility
// cannot be bypassed by a previously rendered preview or a slow model call.
func currentBatch(ctx context.Context, st *store.Store, kinds []string, batch []store.ScanCandidate) ([]store.ScanCandidate, error) {
	if len(batch) == 0 {
		return nil, nil
	}
	selection := store.ScanSelection{Program: batch[0].Platform + "/" + batch[0].Handle, ExactTargets: true}
	for _, c := range batch {
		selection.Targets = append(selection.Targets, c.Target)
	}
	current, err := st.ScanSelectedCandidates(ctx, kinds, len(batch), selection)
	if err != nil {
		return nil, err
	}
	eligible := make(map[string]bool, len(current))
	for _, c := range current {
		eligible[c.Target] = true
	}
	out := make([]store.ScanCandidate, 0, len(batch))
	for _, c := range batch {
		if eligible[c.Target] {
			out = append(out, c)
		}
	}
	return out, nil
}
