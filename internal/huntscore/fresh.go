package huntscore

import (
	"cmp"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/scope"
	"github.com/mdpsec/huntdeck/internal/store"
)

func fresh(p store.ScoreProgram, entries []store.ScoreEntry, raisedAt time.Time, now time.Time) store.HuntPart {
	part := store.HuntPart{Key: Fresh, Known: true}
	var points float64
	var week, month, quarter, wild, wild90 int
	roots := map[string]bool{}
	roots90 := map[string]bool{}
	seenByApex := map[string]int{}
	var newest *store.ScoreEntry
	order := make([]int, len(entries))
	for i := range entries {
		order[i] = i
	}
	slices.SortFunc(order, func(a, b int) int {
		ea, eb := entries[a], entries[b]
		wa, wb := ea.AssetType == scope.AssetWildcard, eb.AssetType == scope.AssetWildcard
		if wa != wb {
			if wa {
				return -1
			}
			return 1
		}
		za, zb := ea.AddedAt.IsZero(), eb.AddedAt.IsZero()
		if za != zb {
			if za {
				return 1
			}
			return -1
		}
		if n := ea.AddedAt.Compare(eb.AddedAt); n != 0 {
			return n
		}
		return cmp.Compare(ea.Identifier, eb.Identifier)
	})
	for _, idx := range order {
		e := entries[idx]
		age := now.Sub(e.AddedAt)
		if e.AddedAt.IsZero() || age < 0 {
			continue
		}
		w := decay(age, 14) * assetWeight(e.AssetType)
		switch {
		case !p.OffersBounty:
			w *= 0.5
		case !e.Bounty:
			w *= 0.4
		}
		w *= severityWeight(e.MaxSeverity)
		apex := entryApex(e)
		if apex != "" {
			seenByApex[apex]++
			if n := seenByApex[apex]; n > 1 {
				w *= 1.0 / math.Sqrt(float64(n))
			}
		}
		allowNewRoot := false
		if e.InternalNetwork {
			w *= 0.25
		} else if e.ThirdPartySurface {
			w *= 0.30
		} else if e.CoveredByWildcard || e.RegionalShard {
			w *= 0.25
		} else if e.NewRoot && !e.StaticOrContent {
			w *= 1.5
			allowNewRoot = true
		}
		if e.StaticOrContent {
			w *= 0.50
		}
		points += w
		if age <= 7*24*time.Hour {
			week++
		}
		if age <= 30*24*time.Hour {
			month++
			if e.AssetType == scope.AssetWildcard {
				wild++
			}
			if allowNewRoot {
				for _, root := range novelRoots(e) {
					roots[root] = true
				}
			}
		}
		if age <= Window {
			quarter++
			if e.AssetType == scope.AssetWildcard {
				wild90++
			}
			if allowNewRoot {
				for _, root := range novelRoots(e) {
					roots90[root] = true
				}
			}
		}
		if !scope.HiddenName(e.Identifier) && (newest == nil || e.AddedAt.After(newest.AddedAt) || (e.AddedAt.Equal(newest.AddedAt) && e.Identifier < newest.Identifier)) {
			newest = &entries[idx]
		}
	}
	if month > 0 {
		weekNote := ""
		if week > 0 && week < month {
			weekNote = " (" + strconv.Itoa(week) + " this week)"
		}
		part.Reasons = append(part.Reasons, freshScopeReason(month, "30 days", weekNote, wild, roots))
	} else if quarter > 0 {
		part.Reasons = append(part.Reasons, freshScopeReason(quarter, "90 days", "", wild90, roots90))
	}
	if newest != nil {
		part.Reasons = append(part.Reasons, "Newest: "+newest.Identifier+", "+ago(now.Sub(newest.AddedAt)))
	}
	event := func(at *time.Time, within time.Duration, halfLife, weight float64, what string) {
		if at == nil || now.Sub(*at) > within || at.After(now) {
			return
		}
		points += weight * decay(now.Sub(*at), halfLife)
		part.Reasons = append(part.Reasons, what+" "+ago(now.Sub(*at)))
	}
	lockedTeaser := p.ScopeUnavailable && p.InScope == 0
	invited := p.InvitedAt
	if invited == nil {
		invited = p.JoinedAt
	}
	if invited == nil && p.NewPrivate && !lockedTeaser {
		invited = p.NewAt
	}
	if p.Private {
		event(invited, 30*24*time.Hour, 14, 8, "Invited")
	}
	launched := p.StartedAt
	if (launched == nil || launched.IsZero()) && p.NewAt != nil && !p.NewPrivate {
		hasOlderScope := !p.EarliestScopeAt.IsZero() && p.EarliestScopeAt.Before(p.NewAt.Add(-7*24*time.Hour))
		hasPriorReports := p.TotalReports != nil && *p.TotalReports >= 10
		if !hasOlderScope && !hasPriorReports {
			launched = p.NewAt
		}
	}
	event(launched, 30*24*time.Hour, 14, 6, "New program, launched")
	event(p.ResumedAt, 14*24*time.Hour, 7, 4, "Reopened")
	if !raisedAt.IsZero() {
		event(&raisedAt, 30*24*time.Hour, 14, 5, "Bounty table raised")
	}
	part.Score = saturate(points, 8)
	if len(part.Reasons) == 0 {
		if p.FirstSeenAt != nil && !p.FirstSeenAt.IsZero() && !p.FirstSeenAt.After(now) &&
			(p.ScopeHistoryAt == nil || p.ScopeHistoryAt.IsZero()) && !p.HasPlatformDates &&
			now.Sub(*p.FirstSeenAt) < Window {
			part.Known = false
			if age := now.Sub(*p.FirstSeenAt); age < 24*time.Hour {
				part.Reasons = []string{"Tracked for less than a day; older scope changes unknown"}
			} else {
				part.Reasons = []string{"Tracked for " + plural(int(age.Hours()/24), "day", "days") + "; older scope changes unknown"}
			}
		} else {
			part.Reasons = []string{"No new scope in the last 90 days"}
		}
	}
	return part
}

func freshScopeReason(count int, windowLabel, weekNote string, wilds int, roots map[string]bool) string {
	var extra []string
	if wilds > 0 {
		extra = append(extra, plural(wilds, "wildcard", "wildcards"))
	}
	if len(roots) > 0 {
		extra = append(extra, plural(len(roots), "new root domain", "new root domains"))
	}
	r := plural(count, "asset", "assets") + " added in the last " + windowLabel + weekNote
	if len(extra) > 0 {
		r += ": " + strings.Join(extra, ", ")
	}
	return r
}

func assetWeight(assetType string) float64 {
	switch assetType {
	case scope.AssetWildcard:
		return 3
	case scope.AssetDomain:
		return 1.5
	case scope.AssetURL, scope.AssetAPI, scope.AssetIP, scope.AssetAndroid, scope.AssetIOS:
		return 1
	case scope.AssetCIDR:
		return 2
	}
	return 0.5
}

// severityWeight values an asset by the worst severity it pays for; most
// assets don't say, which counts as high.
func severityWeight(sev string) float64 {
	switch strings.ToLower(sev) {
	case "critical":
		return 1.2
	case "medium":
		return 0.8
	case "low":
		return 0.6
	case "none":
		return 0.3
	}
	return 1
}

func entryApex(e store.ScoreEntry) string {
	if e.Apex != "" {
		return e.Apex
	}
	for _, t := range e.Targets {
		if t.Apex != "" {
			return t.Apex
		}
	}
	return ""
}

// Legacy/direct inputs may only carry the boolean. Stored entries carry the
// exact apexes, so one mixed entry cannot make an already-known root novel.
func novelRoots(e store.ScoreEntry) []string {
	if len(e.NewRoots) > 0 {
		return e.NewRoots
	}
	if !e.NewRoot {
		return nil
	}
	seen := map[string]bool{}
	for _, t := range e.Targets {
		if t.Apex != "" {
			seen[t.Apex] = true
		}
	}
	if len(seen) == 0 {
		for _, t := range scope.Targets(e.AssetType, e.Identifier) {
			if t.Apex != "" {
				seen[t.Apex] = true
			}
		}
	}
	roots := make([]string, 0, len(seen))
	for apex := range seen {
		roots = append(roots, apex)
	}
	return roots
}
