package web

import (
	"fmt"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/reports"
	"github.com/mdpsec/huntdeck/internal/store"
)

// Reports › Standing (/reports/standing): the user's researcher standing,
// acceptance rates, caps, ranks, points and verification state across every
// configured platform. Private, like Reports and Analytics.

var standingPlatformOrder = []string{
	"hackerone",
	"bugcrowd",
	"intigriti",
	"yeswehack",
	"vulbox",
	"issuehunt",
	"gobugfree",
	"inspectiv",
}

type standingView struct {
	ConfiguredCount int
	SyncedCount     int
	VerifiedCount   int
	TotalReports    int
	TotalValid      int
	TotalOpen       int
	LatestCapture   time.Time
	CanRefresh      bool
	Cards           []standingCard
}

type standingMetric struct {
	LabelKey string
	Value    string
	SubKey   string
	SubValue string
	Tone     string // "", "ok", "warn", "bad"
}

type standingBar struct {
	LabelKey  string
	ValueText string
	Min       float64
	Max       float64
	Low       float64
	High      float64
	Optimum   float64
	Value     float64
}

type standingBadge struct {
	LabelKey string
	RawLabel string
	Tone     string // "", "ok", "warn", "bad", "info"
}

type standingCard struct {
	Platform     string
	Configured   bool
	HasData      bool
	CapturedAt   time.Time
	Username     string
	DisplayName  string
	ProfileURL   string
	Country      string
	Badges       []standingBadge
	H1           *researcherStatsView
	Metrics      []standingMetric
	Bars         []standingBar
	AlertKey     string
	AlertReason  string
	CapLiftAt    string
	EmptyHintKey string
	ReportsTotal int
	ReportsValid int
	ReportsOpen  int
	Earned       []reports.Amount
}

func (s *server) refreshStanding(w http.ResponseWriter, r *http.Request) {
	if s.RefreshStanding == nil {
		http.Redirect(w, r, "/reports/standing?err=standing-unavailable", http.StatusSeeOther)
		return
	}
	updated, failed := s.RefreshStanding(r.Context())
	switch {
	case updated > 0 && failed > 0:
		http.Redirect(w, r, "/reports/standing?msg=standing-partial", http.StatusSeeOther)
	case updated > 0:
		http.Redirect(w, r, "/reports/standing?msg=standing-refreshed", http.StatusSeeOther)
	case failed > 0:
		http.Redirect(w, r, "/reports/standing?err=standing-failed", http.StatusSeeOther)
	default:
		http.Redirect(w, r, "/reports/standing?msg=standing-none", http.StatusSeeOther)
	}
}

func (s *server) reportsStanding(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	allStats, err := s.Store.AllResearcherStats(ctx)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	allReports, err := s.Store.MyReports(ctx, store.ReportFilter{})
	if err != nil {
		s.serverError(w, r, err)
		return
	}

	reportsByPlat := map[string][]store.MyReport{}
	for _, rep := range allReports {
		reportsByPlat[rep.Platform] = append(reportsByPlat[rep.Platform], rep)
	}

	configured := map[string]bool{}
	for _, p := range s.Platforms {
		configured[p.Name] = true
	}

	seen := map[string]bool{}
	var order []string
	addPlat := func(name string) {
		if name == "" || name == "independent" || seen[name] {
			return
		}
		if !configured[name] && len(reportsByPlat[name]) == 0 {
			if _, hasStat := allStats[name]; !hasStat {
				return
			}
		}
		seen[name] = true
		order = append(order, name)
	}
	for _, name := range standingPlatformOrder {
		addPlat(name)
	}
	var extra []string
	for name := range configured {
		if !seen[name] {
			extra = append(extra, name)
		}
	}
	for name := range allStats {
		if !seen[name] {
			extra = append(extra, name)
		}
	}
	for name := range reportsByPlat {
		if !seen[name] {
			extra = append(extra, name)
		}
	}
	slices.Sort(extra)
	for _, name := range extra {
		addPlat(name)
	}

	v := standingView{
		ConfiguredCount: len(configured),
		CanRefresh:      s.RefreshStanding != nil,
	}

	for _, name := range order {
		rsList := reportsByPlat[name]
		var totalValid, totalOpen int
		for _, rep := range rsList {
			if reports.Valid(rep.State) {
				totalValid++
			}
			if reports.Open(rep.State) && rep.GoneAt == nil {
				totalOpen++
			}
		}
		v.TotalReports += len(rsList)
		v.TotalValid += totalValid
		v.TotalOpen += totalOpen

		st, hasData := allStats[name]
		card := standingCard{
			Platform:     name,
			Configured:   configured[name],
			HasData:      hasData,
			ReportsTotal: len(rsList),
			ReportsValid: totalValid,
			ReportsOpen:  totalOpen,
			Earned:       reports.Earned(rsList, nil),
		}

		if hasData {
			v.SyncedCount++
			captured := st.CapturedAt
			if v.LatestCapture.IsZero() || captured.After(v.LatestCapture) {
				v.LatestCapture = captured
			}
			if st.Verified != nil && *st.Verified {
				v.VerifiedCount++
			}
			card.CapturedAt = st.CapturedAt
			card.Username = st.Username
			card.DisplayName = st.DisplayName
			card.ProfileURL = st.ProfileURL
			if name == "hackerone" && card.ProfileURL == "" && card.Username != "" {
				card.ProfileURL = "https://hackerone.com/" + url.PathEscape(card.Username)
			}
			card.Country = st.Country
			card.Badges = buildStandingBadges(st.ResearcherStats)

			if name == "hackerone" {
				card.H1 = buildStandingH1View(st)
			} else {
				card.Metrics, card.Bars, card.AlertKey, card.AlertReason, card.CapLiftAt = buildStandingMetrics(name, st.ResearcherStats)
			}
		} else {
			card.EmptyHintKey = standingEmptyHint(name, configured[name])
		}
		v.Cards = append(v.Cards, card)
	}

	s.render(w, r, http.StatusOK, "reportsstanding", pageData{Title: "Standing", Nav: "standing", Data: v})
}

func standingEmptyHint(platformName string, configured bool) string {
	if !configured {
		return "Historical reports are recorded locally; add this account in Settings to sync live standing."
	}
	switch platformName {
	case "hackerone", "bugcrowd", "intigriti":
		return "No standing synced yet. Ensure website login credentials are saved and click Refresh standing."
	case "yeswehack", "vulbox", "gobugfree", "inspectiv", "issuehunt":
		return "No standing synced yet. Click Refresh standing or run a poll to fetch your account metrics."
	default:
		return "No live standing metrics available for this source."
	}
}

func buildStandingBadges(rs platform.ResearcherStats) []standingBadge {
	var badges []standingBadge
	if rs.Verified != nil {
		if *rs.Verified {
			badges = append(badges, standingBadge{LabelKey: "Verified", Tone: "ok"})
		} else {
			badges = append(badges, standingBadge{LabelKey: "Unverified", Tone: "warn"})
		}
	}
	if rs.SanctionCleared != nil && *rs.SanctionCleared {
		badges = append(badges, standingBadge{LabelKey: "Sanction cleared", Tone: "info"})
	}
	if rs.ProfileCompleted != nil && *rs.ProfileCompleted {
		badges = append(badges, standingBadge{LabelKey: "Profile complete", Tone: ""})
	}
	if rs.AtCap != nil && *rs.AtCap {
		badges = append(badges, standingBadge{LabelKey: "At cap", Tone: "bad"})
	}
	if rs.SeasonTier != "" {
		badges = append(badges, standingBadge{RawLabel: rs.SeasonTier, Tone: "info"})
	}
	if rs.LevelName != "" {
		badges = append(badges, standingBadge{RawLabel: rs.LevelName, Tone: ""})
	}
	return badges
}

func buildStandingH1View(st store.ResearcherStats) *researcherStatsView {
	return &researcherStatsView{
		HasData:    true,
		Username:   st.Username,
		ProfileURL: st.ProfileURL,
		CapturedAt: st.CapturedAt,
		Windows: []researcherWindowView{
			standingH1Window("90d", "90 Days", true, st.Last90Days),
			standingH1Window("1y", "Past Year", false, st.PastYear),
			standingH1Window("all", "All time", false, st.AllTime),
		},
	}
}

func standingH1Window(key, labelKey string, checked bool, w platform.ResearcherWindowStats) researcherWindowView {
	v := researcherWindowView{
		Key:        key,
		LabelKey:   labelKey,
		Checked:    checked,
		Signal:     "—",
		SignalPct:  "—",
		Impact:     "—",
		ImpactPct:  "—",
		Reputation: "—",
		Rank:       "—",
	}
	if w.Signal != nil {
		v.Signal = fmt.Sprintf("%.2f", *w.Signal)
		v.SignalNeg = *w.Signal < 0
	}
	if w.SignalPercentile != nil {
		v.SignalPct = fmt.Sprintf("%d%%", *w.SignalPercentile)
	}
	if w.Impact != nil {
		v.Impact = fmt.Sprintf("%.2f", *w.Impact)
	}
	if w.ImpactPercentile != nil {
		v.ImpactPct = fmt.Sprintf("%d%%", *w.ImpactPercentile)
	}
	if w.Reputation != nil {
		v.Reputation = formatCount(float64(*w.Reputation), "")
	}
	if w.Rank != nil && *w.Rank > 0 && *w.Rank <= 100 {
		v.Rank = "#" + formatCount(float64(*w.Rank), "")
	}
	return v
}

func buildStandingMetrics(platformName string, rs platform.ResearcherStats) (metrics []standingMetric, bars []standingBar, alertKey, alertReason, capLiftAt string) {
	if rs.WeeklyCap != nil || rs.WeeklyRemaining != nil {
		rem := deref(rs.WeeklyRemaining)
		capVal := deref(rs.WeeklyCap)
		tone := "ok"
		if rs.AtCap != nil && *rs.AtCap {
			tone = "bad"
		} else if capVal > 0 && rem <= 1 {
			tone = "warn"
		}
		metrics = append(metrics, standingMetric{
			LabelKey: "Weekly remaining",
			Value:    fmt.Sprintf("%d / %d", rem, capVal),
			SubKey:   "submissions allowed",
			Tone:     tone,
		})
		if capVal > 0 {
			used := max(0, capVal-rem)
			bars = append(bars, standingBar{
				LabelKey:  "Weekly quota used",
				ValueText: fmt.Sprintf("%d / %d", used, capVal),
				Min:       0,
				Max:       float64(capVal),
				Low:       math.Max(1, float64(capVal)*0.5),
				High:      math.Max(1, float64(capVal)*0.85),
				Optimum:   0,
				Value:     float64(used),
			})
		}
	}

	if rs.AcceptanceRate != nil {
		tone := ""
		var subKey, subVal string
		if rs.AcceptanceThreshold != nil {
			subKey = "Threshold"
			subVal = trimFloat(*rs.AcceptanceThreshold, 1) + "%"
			if *rs.AcceptanceRate < *rs.AcceptanceThreshold {
				tone = "warn"
			} else {
				tone = "ok"
			}
		}
		metrics = append(metrics, standingMetric{
			LabelKey: "Acceptance rate",
			Value:    trimFloat(*rs.AcceptanceRate, 1) + "%",
			SubKey:   subKey,
			SubValue: subVal,
			Tone:     tone,
		})
		low := 20.0
		if rs.AcceptanceThreshold != nil {
			low = *rs.AcceptanceThreshold
		}
		bars = append(bars, standingBar{
			LabelKey:  "Acceptance rate",
			ValueText: trimFloat(*rs.AcceptanceRate, 1) + "%",
			Min:       0,
			Max:       100,
			Low:       low,
			High:      75,
			Optimum:   100,
			Value:     math.Min(100, math.Max(0, *rs.AcceptanceRate)),
		})
	}

	if rs.EvaluatedCount != nil {
		var subKey, subVal string
		if rs.MinEvaluated != nil && rs.EvaluationWindow != nil {
			subKey = "Window"
			subVal = fmt.Sprintf("%dd · min %d", *rs.EvaluationWindow, *rs.MinEvaluated)
		} else if rs.EvaluationWindow != nil {
			subKey = "Window"
			subVal = fmt.Sprintf("%dd", *rs.EvaluationWindow)
		}
		metrics = append(metrics, standingMetric{
			LabelKey: "Evaluated",
			Value:    strconv.Itoa(*rs.EvaluatedCount),
			SubKey:   subKey,
			SubValue: subVal,
		})
	}

	if rs.AllTime.Reputation != nil {
		metrics = append(metrics, standingMetric{
			LabelKey: "Reputation",
			Value:    thousands(strconv.Itoa(*rs.AllTime.Reputation)),
		})
	}

	if rs.Points != nil {
		metrics = append(metrics, standingMetric{
			LabelKey: "Points",
			Value:    thousands(strconv.Itoa(*rs.Points)),
		})
	}

	if rs.Impact != nil {
		metrics = append(metrics, standingMetric{
			LabelKey: "Impact",
			Value:    trimFloat(*rs.Impact, 2),
		})
	}

	if rs.SeasonScore != nil {
		metrics = append(metrics, standingMetric{
			LabelKey: "Season score",
			Value:    thousands(strconv.Itoa(*rs.SeasonScore)),
			SubValue: rs.SeasonTier,
		})
	}

	if rs.Rank != nil && *rs.Rank > 0 {
		metrics = append(metrics, standingMetric{
			LabelKey: "Rank",
			Value:    "#" + thousands(strconv.Itoa(*rs.Rank)),
		})
	} else if rs.RankLabel != "" {
		metrics = append(metrics, standingMetric{
			LabelKey: "Rank",
			Value:    rs.RankLabel,
		})
	}

	if rs.ReportsCount != nil {
		metrics = append(metrics, standingMetric{
			LabelKey: "Platform reports",
			Value:    thousands(strconv.Itoa(*rs.ReportsCount)),
		})
	}

	if rs.MonthBounty != "" {
		metrics = append(metrics, standingMetric{
			LabelKey: "Monthly bounty",
			Value:    rs.MonthBounty,
		})
	}

	if rs.LevelCur != nil && rs.LevelMax != nil && *rs.LevelMax > 0 {
		var subKey, subVal string
		if rs.LevelExp != nil {
			subKey = "Total EXP"
			subVal = thousands(strconv.Itoa(*rs.LevelExp))
		}
		bars = append(bars, standingBar{
			LabelKey:  "Level progress",
			ValueText: fmt.Sprintf("%d / %d EXP", *rs.LevelCur, *rs.LevelMax),
			Min:       0,
			Max:       float64(*rs.LevelMax),
			Low:       float64(*rs.LevelMax) * 0.25,
			High:      float64(*rs.LevelMax) * 0.75,
			Optimum:   float64(*rs.LevelMax),
			Value:     math.Min(float64(*rs.LevelMax), float64(max(0, *rs.LevelCur))),
		})
		if subKey != "" || rs.LevelName != "" {
			metrics = append(metrics, standingMetric{
				LabelKey: "Level",
				Value:    rs.LevelName,
				SubKey:   subKey,
				SubValue: subVal,
			})
		}
	}

	if rs.FollowedPrograms != nil {
		metrics = append(metrics, standingMetric{
			LabelKey: "Followed programs",
			Value:    thousands(strconv.Itoa(*rs.FollowedPrograms)),
		})
	}

	if rs.AssignedPrograms != nil {
		metrics = append(metrics, standingMetric{
			LabelKey: "Assigned programs",
			Value:    thousands(strconv.Itoa(*rs.AssignedPrograms)),
		})
	}

	if platformName == "bugcrowd" && rs.AtCap != nil && *rs.AtCap {
		alertKey = "Submission allowance reached"
		alertReason = strings.TrimSpace(rs.CapReason)
		capLiftAt = strings.TrimSpace(rs.CapLiftAt)
	}

	return metrics, bars, alertKey, alertReason, capLiftAt
}

func trimFloat(v float64, prec int) string {
	s := strconv.FormatFloat(v, 'f', prec, 64)
	if strings.ContainsRune(s, '.') {
		s = strings.TrimRight(s, "0")
		s = strings.TrimRight(s, ".")
	}
	return s
}
