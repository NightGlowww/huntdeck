package main

import (
	"fmt"
	"io"
	"math"
	"sort"

	"github.com/mdpsec/huntdeck/internal/store"
)

type backtestMetrics struct {
	Selected, Unknown                           int
	CaptureUSD, Precision, PrecisionUpper, NDCG float64
	NDCGKnown                                   bool
}

func evaluationOrder(scores []store.ProgramScoreAt, queue []store.QueueScore) ([]int64, []int64, error) {
	eligible := map[int64]bool{}
	filtered := make([]store.ProgramScoreAt, 0, len(scores))
	for _, s := range scores {
		if !s.GateKnown || s.Gate != "" {
			continue
		}
		if math.IsNaN(s.Score) || math.IsInf(s.Score, 0) {
			return nil, nil, fmt.Errorf("non-finite program score")
		}
		filtered = append(filtered, s)
		eligible[s.ProgramID] = true
	}
	sort.Slice(filtered, func(i, j int) bool {
		if filtered[i].Score != filtered[j].Score {
			return filtered[i].Score > filtered[j].Score
		}
		return filtered[i].ProgramID < filtered[j].ProgramID
	})
	hs := make([]int64, 0, len(filtered))
	for _, s := range filtered {
		hs = append(hs, s.ProgramID)
	}
	q := append([]store.QueueScore(nil), queue...)
	sort.Slice(q, func(i, j int) bool {
		if q[i].Score != q[j].Score {
			return q[i].Score > q[j].Score
		}
		if q[i].ProgramID != q[j].ProgramID {
			return q[i].ProgramID < q[j].ProgramID
		}
		if q[i].Kind != q[j].Kind {
			return q[i].Kind < q[j].Kind
		}
		return q[i].Value < q[j].Value
	})
	qo := make([]int64, 0, len(q))
	seen := map[int64]bool{}
	for _, r := range q {
		if math.IsNaN(r.Score) || math.IsInf(r.Score, 0) {
			return nil, nil, fmt.Errorf("non-finite queue score")
		}
		if !eligible[r.ProgramID] {
			return nil, nil, fmt.Errorf("queue snapshot includes a program outside the eligible HuntScore universe")
		}
		if !seen[r.ProgramID] {
			seen[r.ProgramID] = true
			qo = append(qo, r.ProgramID)
		}
	}
	return hs, qo, nil
}

func outcomeTotal(p store.EvaluationOutcome) float64 {
	// Map iteration must not change rounded totals through floating-point order.
	ids := make([]int64, 0, len(p.USDByProgram))
	for id := range p.USDByProgram {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	var sum float64
	for _, id := range ids {
		sum += p.USDByProgram[id]
	}
	return sum
}

func rankingMetrics(order []int64, paid store.EvaluationOutcome, k int) backtestMetrics {
	m := backtestMetrics{Selected: min(k, len(order))}
	if k <= 0 {
		return m
	}
	hits := 0
	for _, id := range order[:m.Selected] {
		m.CaptureUSD += paid.USDByProgram[id]
		if paid.PaidPrograms[id] {
			hits++
		} else {
			m.Unknown++ // absence of a public paid outcome is not a negative label
		}
	}
	m.Precision = float64(hits) / float64(k)
	m.PrecisionUpper = float64(hits+m.Unknown) / float64(k)
	ideal := make([]float64, 0, len(paid.USDByProgram))
	for _, gain := range paid.USDByProgram {
		ideal = append(ideal, gain)
	}
	sort.Sort(sort.Reverse(sort.Float64Slice(ideal)))
	var dcg, idcg float64
	for i, id := range order[:min(25, len(order))] {
		dcg += paid.USDByProgram[id] / math.Log2(float64(i+2))
	}
	for i, gain := range ideal[:min(25, len(ideal))] {
		idcg += gain / math.Log2(float64(i+2))
	}
	if idcg > 0 {
		m.NDCGKnown = true
		m.NDCG = math.Min(1, dcg/idcg)
	}
	return m
}

func printRankingMetrics(out io.Writer, name string, k int, m backtestMetrics, total float64) {
	fmt.Fprintf(out, "  %-9s top-%d selected=%d ", name, k, m.Selected)
	if total > 0 {
		fmt.Fprintf(out, "captures $%.2f of $%.2f observed (%.1f%%); ", m.CaptureUSD, total, 100*m.CaptureUSD/total)
	} else {
		fmt.Fprint(out, "capture/NDCG unknown (no convertible shown amounts); ")
	}
	if m.Unknown > 0 {
		fmt.Fprintf(out, "precision@%d=[%.3f,%.3f] (%d selected outcomes unknown)", k, m.Precision, m.PrecisionUpper, m.Unknown)
	} else {
		fmt.Fprintf(out, "precision@%d=%.3f", k, m.Precision)
	}
	if m.NDCGKnown {
		fmt.Fprintf(out, "; observed-NDCG@25=%.3f", m.NDCG)
	}
	fmt.Fprintln(out)
}

func printOutcomeCoverage(out io.Writer, paid store.EvaluationOutcome) {
	type totals struct{ eligible, observed, rewarded, acceptedMarkers, resolutionMarkers int }
	byPlatform := map[string]*totals{}
	for id, c := range paid.Coverage {
		g := byPlatform[c.Platform]
		if g == nil {
			g = &totals{}
			byPlatform[c.Platform] = g
		}
		g.eligible++
		if c.ObservedReports > 0 {
			g.observed++
		}
		if paid.PaidPrograms[id] {
			g.rewarded++
		}
		if c.AcceptedWindowRecorded {
			g.acceptedMarkers++
		}
		if c.ResolutionHistoryRecorded {
			g.resolutionMarkers++
		}
	}
	names := make([]string, 0, len(byPlatform))
	for name := range byPlatform {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		g := byPlatform[name]
		fmt.Fprintf(out, "  coverage %s: eligible=%d, observed=%d, known-positive=%d, accepted-window markers=%d, resolution-history markers=%d; negative labels unverified\n", name, g.eligible, g.observed, g.rewarded, g.acceptedMarkers, g.resolutionMarkers)
	}
}
