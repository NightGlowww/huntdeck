package store

import (
	"container/heap"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"sort"
	"time"

	"github.com/mdpsec/huntdeck/internal/huntqueue"
	"github.com/mdpsec/huntdeck/internal/testability"
)

// QueueCandidates scores the whole eligible source stream before limiting it.
// Each program's best target is reserved first; remaining places take the best
// global scores. Increasing a large program's target count cannot erase a
// stronger small program before it is even scored.
func (s *Store) QueueCandidates(ctx context.Context, limit int) ([]QueueInput, error) {
	selected, _, err := s.selectQueueCandidates(ctx, s.Now(), QueueFilter{}, limit, 0)
	if err != nil {
		return nil, err
	}
	out := make([]QueueInput, len(selected))
	for i, row := range selected {
		out[i] = row.Input
	}
	return out, nil
}

// QueueCandidatesFiltered is the fresh CLI path: filters precede both the
// per-program reservation and the global retention limit, just as on the page.
func (s *Store) QueueCandidatesFiltered(ctx context.Context, filter QueueFilter, limit int) ([]QueueInput, error) {
	selected, _, err := s.selectQueueCandidates(ctx, s.Now(), filter, limit, MinQueueScore)
	if err != nil {
		return nil, err
	}
	out := make([]QueueInput, len(selected))
	for i, row := range selected {
		out[i] = row.Input
	}
	return out, nil
}

func queueInputMatches(in QueueInput, f QueueFilter, now time.Time) bool {
	if f.Platform != "" && in.Platform != f.Platform {
		return false
	}
	if f.Program != "" && in.Platform+"/"+in.Handle != f.Program {
		return false
	}
	if f.Kind != "" && in.Kind != f.Kind {
		return false
	}
	if f.Paying && !in.ProgramPays {
		return false
	}
	if f.BountyOnly && (!in.ProgramPays || !in.BountyKnown || !in.BountyEligible) {
		return false
	}
	if f.Ready && !in.Ready {
		return false
	}
	if f.Artex && !in.ArtexReady {
		return false
	}
	if f.Scanned == "yes" && !in.HandedOff || f.Scanned == "no" && in.HandedOff {
		return false
	}
	if days, ok := AddedDays(f.Added); ok && in.AddedAt.Before(now.AddDate(0, 0, -days)) {
		return false
	}
	return true
}

type scoredQueueInput struct {
	Input  QueueInput
	Result huntqueue.Result
}

func betterQueueInput(a, b scoredQueueInput) bool {
	if (a.Result.Gate == huntqueue.GateNone) != (b.Result.Gate == huntqueue.GateNone) {
		return a.Result.Gate == huntqueue.GateNone
	}
	if a.Result.Score != b.Result.Score {
		return a.Result.Score > b.Result.Score
	}
	if ap, bp := huntqueue.KindPriority(a.Input.Kind), huntqueue.KindPriority(b.Input.Kind); ap != bp {
		return ap < bp
	}
	if a.Input.Kind != b.Input.Kind {
		return a.Input.Kind < b.Input.Kind
	}
	if a.Input.Value != b.Input.Value {
		return a.Input.Value < b.Input.Value
	}
	return a.Input.ProgramID < b.Input.ProgramID
}

type queueHead []scoredQueueInput

func (h queueHead) Len() int           { return len(h) }
func (h queueHead) Less(i, j int) bool { return betterQueueInput(h[j], h[i]) } // worst first
func (h queueHead) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *queueHead) Push(x any)        { *h = append(*h, x.(scoredQueueInput)) }
func (h *queueHead) Pop() any          { old := *h; n := len(old); x := old[n-1]; *h = old[:n-1]; return x }

type queueTargetKey struct {
	ProgramID   int64
	Kind, Value string
}

func queueKey(in QueueInput) queueTargetKey { return queueTargetKey{in.ProgramID, in.Kind, in.Value} }

func (s *Store) selectQueueCandidates(ctx context.Context, now time.Time, filter QueueFilter, limit int, floor float64) ([]scoredQueueInput, QueueCoverage, error) {
	if limit <= 0 {
		limit = 2000
	}
	coverage := QueueCoverage{Known: true, ModelVersion: huntqueue.ModelVersion, ComputedAt: now.UTC()}
	best := map[int64]scoredQueueInput{}
	head := make(queueHead, 0, limit)
	programs := map[int64]bool{}
	source, err := s.eachQueueCandidate(ctx, now, func(in QueueInput) error {
		if !queueInputMatches(in, filter, now) {
			return nil
		}
		coverage.Candidates++
		programs[in.ProgramID] = true
		row := scoredQueueInput{Input: in, Result: huntqueue.Score(in.ScoringInputs(now))}
		if row.Result.Gate == huntqueue.GateNone && row.Result.Score < floor {
			coverage.BelowFloor++
			return nil
		}
		previous, exists := best[in.ProgramID]
		if !exists || betterQueueInput(row, previous) {
			best[in.ProgramID] = row
		}
		if len(head) < limit {
			heap.Push(&head, row)
		} else if betterQueueInput(row, head[0]) {
			head[0] = row
			heap.Fix(&head, 0)
		}
		return nil
	})
	if err != nil {
		return nil, coverage, err
	}
	coverage.Source = source
	coverage.CandidatePrograms = len(programs)
	representatives := make([]scoredQueueInput, 0, len(best))
	for _, row := range best {
		representatives = append(representatives, row)
	}
	sort.Slice(representatives, func(i, j int) bool { return betterQueueInput(representatives[i], representatives[j]) })
	out := make([]scoredQueueInput, 0, limit)
	seen := map[queueTargetKey]bool{}
	for _, row := range representatives {
		if len(out) == limit {
			break
		}
		out = append(out, row)
		seen[queueKey(row.Input)] = true
	}
	sort.Slice(head, func(i, j int) bool { return betterQueueInput(head[i], head[j]) })
	for _, row := range head {
		if filter.OnePerProgram {
			break
		}
		if len(out) == limit {
			break
		}
		key := queueKey(row.Input)
		if !seen[key] {
			out = append(out, row)
			seen[key] = true
		}
	}
	sort.Slice(out, func(i, j int) bool { return betterQueueInput(out[i], out[j]) })
	coverage.Retained = len(out)
	coverage.RetainedPrograms = min(len(best), limit)
	coverage.Truncated = coverage.Candidates - coverage.BelowFloor - coverage.Retained
	return out, coverage, nil
}

// Target evidence comes from live scope entries, not the materialized target's
// obsolete bounty flag. Grouping preserves overlapping scopes without repeating
// candidates, and the shared scanner marker remains per exact target or apex.
func (s *Store) eachQueueCandidate(ctx context.Context, now time.Time, visit func(QueueInput) error) (*QueueScoreSource, error) {
	snapshot, err := s.db.R.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer func() { _ = snapshot.Rollback() }()
	source, err := readQueueScoreSource(ctx, snapshot)
	if err != nil {
		return nil, err
	}
	programs, wildcardRules, newRootTargets, err := s.queuePrograms(ctx, now, snapshot)
	if err != nil {
		return nil, fmt.Errorf("queue programs: %w", err)
	}
	const query = `WITH live_entries AS (
 SELECT st.program_id,st.kind,st.value,e.identifier,e.max_severity,e.reward_tier,e.bounty_eligible,e.instruction
 FROM scope_targets st JOIN scope_entries e ON e.id=st.scope_entry_id
 WHERE e.in_scope=1 AND e.removed_at IS NULL
 UNION ALL
 SELECT program_id,asset_type,identifier,identifier,max_severity,reward_tier,bounty_eligible,instruction
 FROM scope_entries WHERE asset_type IN ('android','ios') AND in_scope=1 AND removed_at IS NULL)
 SELECT ts.program_id,ts.kind,ts.value,ts.apex,ts.score,ts.added_at,
 json_group_array(json_object('identifier',e.identifier,'severity',e.max_severity,'tier',e.reward_tier,'bounty',json(CASE WHEN e.bounty_eligible THEN 'true' ELSE 'false' END),'instruction',e.instruction)),
 EXISTS(SELECT 1 FROM scan_handoffs h WHERE (h.target=ts.value OR h.target=ts.apex) AND h.state <> 'skipped'),
 COALESCE((SELECT h.state FROM scan_handoffs h WHERE (h.target=ts.value OR h.target=ts.apex) AND h.state <> 'skipped'
  ORDER BY (h.target=ts.value) DESC,h.created_at DESC,h.target LIMIT 1),'')
 FROM target_scores ts JOIN programs p ON p.id=ts.program_id
 JOIN live_entries e ON e.program_id=ts.program_id AND e.kind=ts.kind AND e.value=ts.value
 WHERE ` + queueProgramLiveSQL + `
 GROUP BY ts.program_id,ts.kind,ts.value ORDER BY ts.program_id,ts.kind,ts.value`
	rows, err := snapshot.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("queue candidates: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var in QueueInput
		var at, raw string
		if err := rows.Scan(&in.ProgramID, &in.Kind, &in.Value, &in.Apex, &in.TargetScore, &at, &raw, &in.HandedOff, &in.ScanState); err != nil {
			return nil, err
		}
		p := programs[in.ProgramID]
		if p == nil {
			continue
		}
		candidate := p.QueueInput
		candidate.Kind, candidate.Value, candidate.Apex, candidate.TargetScore = in.Kind, in.Value, in.Apex, in.TargetScore
		candidate.AddedAt = parseTS(at)
		candidate.HandedOff, candidate.ScanState = in.HandedOff, in.ScanState
		var entries []queueScopeEvidence
		if err := json.Unmarshal([]byte(raw), &entries); err != nil {
			return nil, fmt.Errorf("queue scope evidence: %w", err)
		}
		candidate.PayoutUSD, candidate.TypicalPayoutUSD, candidate.PayoutKnown, candidate.BountyEligible, candidate.HighOnlyTiers, candidate.PayoutBasis = queueReward(p, in.Value, entries)
		candidate.BountyKnown = true
		candidate.InternalNetwork = testability.IsInternalOrNonRoutable(in.Kind, in.Value)
		candidate.ThirdPartySurface = testability.IsThirdPartyStoreOrRepoHost(in.Kind, in.Value)
		candidate.CoveredByWildcard = isCoveredByWildcard(wildcardRules[in.ProgramID], in.Kind, in.Value, candidate.AddedAt)
		candidate.NewRoot = newRootTargets[queueTargetKey{in.ProgramID, in.Kind, in.Value}] &&
			qualifiesAsNewRoot(in.Kind, in.Value, in.Apex, candidate.CoveredByWildcard)
		candidate.StaticOrContent = testability.IsStaticOrContentURL(in.Kind, in.Value)
		allShard := len(entries) > 0
		allStaging := len(entries) > 0
		allWS := len(entries) > 0
		anyRich := false
		for _, e := range entries {
			if !testability.IsRegionalShard(in.Value, e.Instruction) {
				allShard = false
			}
			if !testability.IsStagingOrTestnetTarget(in.Kind, in.Value, e.Instruction) {
				allStaging = false
			}
			if !testability.IsWebSocketOnly(in.Kind, in.Value, e.Instruction) {
				allWS = false
			}
			if testability.IsRichBusinessSurface(in.Kind, in.Value, e.Instruction) {
				anyRich = true
			}
		}
		if len(entries) == 0 {
			allWS = testability.IsWebSocketOnly(in.Kind, in.Value, "")
		}
		candidate.RegionalShard = allShard
		candidate.StagingOrTestnet = allStaging
		candidate.WebSocketOnly = allWS
		candidate.RichBusinessSurface = anyRich && !allShard && !candidate.InternalNetwork && !candidate.ThirdPartySurface && !candidate.StaticOrContent && !candidate.WebSocketOnly
		candidate.Ready = huntqueue.IsReady(candidate.ScoringInputs(now))
		candidate.ArtexReady = huntqueue.IsArtexReady(candidate.ScoringInputs(now))
		if err := visit(candidate); err != nil {
			return nil, err
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := snapshot.Commit(); err != nil {
		return nil, err
	}
	return source, nil
}
