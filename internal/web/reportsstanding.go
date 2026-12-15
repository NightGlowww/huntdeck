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

// Standing (/standing): the user's researcher standing, acceptance rates,
// caps, ranks, points and verification state across every configured platform.
// Private, like Reports and Analytics.

var standingPlatformOrder = []string{
	"hackerone",
	"bugcrowd",
	"intigriti",
	"yeswehack",
	"vulbox",
	"issuehunt",
	"gobugfree",
	"inspectiv",
	"cyberbay",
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
	HasH1           bool
	H1Windows       []researcherWindowView
	Rows            []standingRow
}

type standingMetric struct {
	LabelKey     string
	Value        string
	SubKey       string
	SubValue     string
	SubFormatKey string
	SubArg1      string
	SubArg2      string
	Tone         string // "", "ok", "warn", "bad"
}

type standingBar struct {
	LabelKey  string
	Prefix    string
	ValueText string
	SuffixKey string
	SuffixVal string
	Min       float64
	Max       float64
	Low       float64
	High      float64
	Optimum   float64
	Value     float64
}

type standingBadge struct {
	LabelKey  string
	RawLabel  string
	TitleKeys []string
	Tone      string // "", "ok", "warn", "bad", "info"
}

type standingRecovery struct {
	SlotLabelKey   string
	SlotTooltipKey string
	SlotAt         time.Time
	SlotDisplay    string
	SlotFull       bool
	LiftLabelKey   string
	LiftAt         time.Time
	LiftDisplay    string
	LiftRaw        string
}

type h1QuotaView struct {
	HasRemaining   bool
	Remaining      int
	Exhausted      bool
	ExhaustionKey  string
	ExhaustionRaw  string
	HasResetPolicy bool
	ResetPolicyKey string
}

type standingGauge struct {
	LabelKey       string
	Value          string
	Tone           string // "", "ok", "warn", "bad"
	MetaKey        string
	MetaValue      string
	MetaFormatKey  string
	MetaArg1       string
	MetaTone       string // "", "ok", "warn", "bad"
	Bar            standingBar
	EvalCount      string
	EvalWindowKey  string
	EvalWindowArg1 string
	EvalWindowArg2 string
	SlotLabelKey   string
	SlotTooltipKey string
	SlotAt         time.Time
	SlotDisplay    string
	SlotFull       bool
	LiftLabelKey   string
	LiftAt         time.Time
	LiftDisplay    string
	LiftRaw        string
}

type standingRow struct {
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
	H1Quota      *h1QuotaView
	ScoreMetrics []standingMetric
	LevelBar     *standingBar
	QuotaGauges  []standingGauge
	Recovery     *standingRecovery
	AlertKey     string
	AlertReason  string
	EmptyHintKey string
	ReportsTotal int
	ReportsValid int
	ReportsOpen  int
	Earned       []reports.Amount
}

func (s *server) refreshStanding(w http.ResponseWriter, r *http.Request) {
	if s.RefreshStanding == nil {
		http.Redirect(w, r, "/standing?err=standing-unavailable", http.StatusSeeOther)
		return
	}
	updated, failed := s.RefreshStanding(r.Context())
	switch {
	case updated > 0 && failed > 0:
		http.Redirect(w, r, "/standing?msg=standing-partial", http.StatusSeeOther)
	case updated > 0:
		http.Redirect(w, r, "/standing?msg=standing-refreshed", http.StatusSeeOther)
	case failed > 0:
		http.Redirect(w, r, "/standing?err=standing-failed", http.StatusSeeOther)
	default:
		http.Redirect(w, r, "/standing?msg=standing-none", http.StatusSeeOther)
	}
}

func (s *server) reportsStanding(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	zone := s.location(ctx)
	now := s.Store.Now()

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
	var syncedRows []standingRow
	var unsyncedRows []standingRow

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
		row := standingRow{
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
			username := strings.TrimSpace(st.Username)
			displayName := strings.TrimSpace(st.DisplayName)
			if platform.IsUUID(username) && displayName != "" {
				username = ""
			}
			row.CapturedAt = st.CapturedAt
			row.Username = username
			row.DisplayName = displayName
			row.ProfileURL = st.ProfileURL
			if name == "hackerone" && row.ProfileURL == "" && row.Username != "" {
				row.ProfileURL = "https://hackerone.com/" + url.PathEscape(row.Username)
			}
			row.Country = st.Country
			row.Badges = buildStandingBadges(st.ResearcherStats)

			if name == "hackerone" {
				row.H1 = buildStandingH1View(st, username, row.ProfileURL)
				row.H1Quota = buildH1QuotaView(st.ResearcherStats)
				v.HasH1 = true
				v.H1Windows = row.H1.Windows
			} else {
				row.ScoreMetrics, row.LevelBar, row.QuotaGauges, row.AlertKey, row.AlertReason = buildStandingMetrics(name, st.ResearcherStats)
				if name == "bugcrowd" {
					attachBugcrowdRecovery(&row, buildBugcrowdRecovery(st.ResearcherStats, rsList, zone, now))
				}
			}
			syncedRows = append(syncedRows, row)
		} else {
			row.EmptyHintKey = standingEmptyHint(name, configured[name])
			unsyncedRows = append(unsyncedRows, row)
		}
	}
	v.Rows = append(syncedRows, unsyncedRows...)

	s.render(w, r, http.StatusOK, "reportsstanding", pageData{Title: "Standing", Nav: "standing", Data: v})
}

func parseStandingTime(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t, true
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, true
	}
	return time.Time{}, false
}

func standingEmptyHint(platformName string, configured bool) string {
	if !configured {
		return "Historical reports are recorded locally; add this account in Settings to sync live standing."
	}
	switch platformName {
	case "hackerone", "bugcrowd", "intigriti":
		return "No standing synced yet. Ensure website login credentials are saved and click Refresh standing."
	case "yeswehack", "vulbox", "gobugfree", "inspectiv", "cyberbay", "issuehunt":
		return "No standing synced yet. Click Refresh standing or run a poll to fetch your account metrics."
	default:
		return "No live standing metrics available for this source."
	}
}

func buildStandingBadges(rs platform.ResearcherStats) []standingBadge {
	var badges []standingBadge
	if rs.Verified != nil {
		var titleKeys []string
		if rs.SanctionCleared != nil && *rs.SanctionCleared {
			titleKeys = append(titleKeys, "Sanction cleared")
		}
		if rs.ProfileCompleted != nil && *rs.ProfileCompleted {
			titleKeys = append(titleKeys, "Profile complete")
		}
		if *rs.Verified {
			badges = append(badges, standingBadge{LabelKey: "Verified", TitleKeys: titleKeys, Tone: "ok"})
		} else {
			badges = append(badges, standingBadge{LabelKey: "Unverified", TitleKeys: titleKeys, Tone: "warn"})
		}
	} else if rs.SanctionCleared != nil && *rs.SanctionCleared {
		badges = append(badges, standingBadge{LabelKey: "Sanction cleared", Tone: "info"})
	}
	if rs.AtCap != nil && *rs.AtCap {
		badges = append(badges, standingBadge{LabelKey: "At cap", Tone: "bad"})
	}
	if rs.LevelName != "" && (rs.LevelMax == nil || *rs.LevelMax <= 0) && len(badges) < 2 {
		badges = append(badges, standingBadge{RawLabel: rs.LevelName, Tone: ""})
	}
	if len(badges) > 2 {
		badges = badges[:2]
	}
	return badges
}

func buildStandingH1View(st store.ResearcherStats, username, profileURL string) *researcherStatsView {
	return &researcherStatsView{
		HasData:    true,
		Username:   username,
		ProfileURL: profileURL,
		CapturedAt: st.CapturedAt,
		Windows: []researcherWindowView{
			standingH1Window("90d", "90 Days", "90d", true, st.Last90Days),
			standingH1Window("1y", "Past Year", "1y", false, st.PastYear),
			standingH1Window("all", "All time", "All", false, st.AllTime),
		},
	}
}

func buildH1QuotaView(rs platform.ResearcherStats) *h1QuotaView {
	if rs.RemainingReports == nil {
		return nil
	}
	q := &h1QuotaView{}
	if rs.RemainingReports != nil {
		q.HasRemaining = true
		q.Remaining = *rs.RemainingReports
		q.Exhausted = *rs.RemainingReports <= 0
		if q.Exhausted {
			q.ExhaustionKey, q.ExhaustionRaw = h1ExhaustionLabel(rs.ExhaustionReason)
		}
	}
	if rs.TrialResetOnTriage != nil {
		q.HasResetPolicy = true
		if *rs.TrialResetOnTriage {
			q.ResetPolicyKey = "Resets on triage/resolve"
		} else {
			q.ResetPolicyKey = "Regenerates over 30 days"
		}
	}
	return q
}

func h1ExhaustionLabel(reason string) (key, raw string) {
	trimmed := strings.TrimSpace(reason)
	switch strings.ToLower(trimmed) {
	case "":
		return "", ""
	case "program_limit":
		return "Program limit reached", ""
	case "platform_budget":
		return "Platform budget exhausted", ""
	default:
		return "", trimmed
	}
}

func standingH1Window(key, labelKey, shortLabelKey string, checked bool, w platform.ResearcherWindowStats) researcherWindowView {
	v := researcherWindowView{
		Key:           key,
		LabelKey:      labelKey,
		ShortLabelKey: shortLabelKey,
		Checked:       checked,
		Signal:        "—",
		SignalPct:     "—",
		Impact:        "—",
		ImpactPct:     "—",
		Reputation:    "—",
		Rank:          "—",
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

func buildStandingMetrics(platformName string, rs platform.ResearcherStats) (scoreMetrics []standingMetric, levelBar *standingBar, quotaGauges []standingGauge, alertKey, alertReason string) {
	if platformName == "bugcrowd" && isZeroBugcrowdCaps(rs) {
		return nil, nil, nil, "", ""
	}
	if rs.WeeklyCap != nil && *rs.WeeklyCap > 0 {
		rem := max(0, deref(rs.WeeklyRemaining))
		capVal := *rs.WeeklyCap
		rem = min(rem, capVal)
		tone := "ok"
		if rs.AtCap != nil && *rs.AtCap {
			tone = "bad"
		} else if rem <= 1 {
			tone = "warn"
		}
		used := max(0, capVal-rem)
		g := standingGauge{
			LabelKey:      "Weekly remaining",
			Value:         fmt.Sprintf("%d / %d", rem, capVal),
			Tone:          tone,
			MetaFormatKey: "Used %s",
			MetaArg1:      strconv.Itoa(used),
			Bar: standingBar{
				LabelKey:  "Weekly quota",
				ValueText: fmt.Sprintf("%d / %d", rem, capVal),
				Min:       0,
				Max:       float64(capVal),
				Low:       math.Max(1, float64(capVal)*0.34),
				High:      math.Max(1, float64(capVal)*0.67),
				Optimum:   float64(capVal),
				Value:     float64(rem),
			},
		}
		if rs.AtCap != nil && *rs.AtCap {
			g.MetaFormatKey = ""
			g.MetaArg1 = ""
			g.MetaKey = "At cap"
			g.MetaTone = "bad"
		}
		quotaGauges = append(quotaGauges, g)
	} else if rs.OpenLimit != nil && *rs.OpenLimit > 0 {
		capVal := *rs.OpenLimit
		rem := capVal
		if rs.RemainingReports != nil {
			rem = min(capVal, max(0, *rs.RemainingReports))
		}
		used := max(0, capVal-rem)
		tone := "ok"
		if (rs.AtCap != nil && *rs.AtCap) || rem <= 0 {
			tone = "bad"
		} else if rem <= 1 {
			tone = "warn"
		}
		g := standingGauge{
			LabelKey:      "Pending budget",
			Value:         fmt.Sprintf("%d / %d", rem, capVal),
			Tone:          tone,
			MetaFormatKey: "Used %s",
			MetaArg1:      strconv.Itoa(used),
			Bar: standingBar{
				LabelKey:  "Pending budget",
				ValueText: fmt.Sprintf("%d / %d", rem, capVal),
				Min:       0,
				Max:       float64(capVal),
				Low:       math.Max(1, float64(capVal)*0.25),
				High:      math.Max(1, float64(capVal)*0.6),
				Optimum:   float64(capVal),
				Value:     float64(rem),
			},
		}
		if (rs.AtCap != nil && *rs.AtCap) || rem <= 0 {
			g.MetaFormatKey = ""
			g.MetaArg1 = ""
			g.MetaKey = "At cap"
			g.MetaTone = "bad"
		}
		quotaGauges = append(quotaGauges, g)
	}

	if rs.AcceptanceRate != nil {
		tone := ""
		var metaKey, metaVal string
		if rs.AcceptanceThreshold != nil && *rs.AcceptanceThreshold > 0 {
			metaKey = "Threshold"
			metaVal = trimFloat(*rs.AcceptanceThreshold, 1) + "%"
			if *rs.AcceptanceRate < *rs.AcceptanceThreshold {
				tone = "warn"
			} else {
				tone = "ok"
			}
		}
		low := 20.0
		if rs.AcceptanceThreshold != nil && *rs.AcceptanceThreshold > 0 {
			low = *rs.AcceptanceThreshold
		}
		g := standingGauge{
			LabelKey:  "Acceptance rate",
			Value:     trimFloat(*rs.AcceptanceRate, 1) + "%",
			Tone:      tone,
			MetaKey:   metaKey,
			MetaValue: metaVal,
			Bar: standingBar{
				LabelKey:  "Acceptance rate",
				ValueText: trimFloat(*rs.AcceptanceRate, 1) + "%",
				Min:       0,
				Max:       100,
				Low:       low,
				High:      75,
				Optimum:   100,
				Value:     math.Min(100, math.Max(0, *rs.AcceptanceRate)),
			},
		}
		if rs.EvaluatedCount != nil {
			g.EvalCount = strconv.Itoa(*rs.EvaluatedCount)
			hasWindow := rs.EvaluationWindow != nil && *rs.EvaluationWindow > 0
			hasMin := rs.MinEvaluated != nil && *rs.MinEvaluated > 0
			if hasWindow && hasMin {
				g.EvalWindowKey = "%s days · min %s"
				g.EvalWindowArg1 = strconv.Itoa(*rs.EvaluationWindow)
				g.EvalWindowArg2 = strconv.Itoa(*rs.MinEvaluated)
			} else if hasWindow {
				g.EvalWindowKey = "%s days"
				g.EvalWindowArg1 = strconv.Itoa(*rs.EvaluationWindow)
			}
		}
		quotaGauges = append(quotaGauges, g)
	}

	if rs.AllTime.Reputation != nil {
		scoreMetrics = append(scoreMetrics, standingMetric{
			LabelKey: "Reputation",
			Value:    thousands(strconv.Itoa(*rs.AllTime.Reputation)),
		})
	}

	combinePointsRank := platformName == "bugcrowd" && rs.Points != nil && rs.Rank != nil && *rs.Rank > 0
	if rs.Points != nil {
		m := standingMetric{
			LabelKey: "Points",
			Value:    thousands(strconv.Itoa(*rs.Points)),
		}
		if combinePointsRank {
			m.SubKey = "Rank"
			m.SubValue = "#" + thousands(strconv.Itoa(*rs.Rank))
		}
		scoreMetrics = append(scoreMetrics, m)
	}

	if rs.Impact != nil {
		scoreMetrics = append(scoreMetrics, standingMetric{
			LabelKey: "Impact",
			Value:    trimFloat(*rs.Impact, 2),
		})
	}

	if rs.SeasonScore != nil {
		scoreMetrics = append(scoreMetrics, standingMetric{
			LabelKey: "Season score",
			Value:    thousands(strconv.Itoa(*rs.SeasonScore)),
			SubValue: rs.SeasonTier,
		})
	} else if t := strings.TrimSpace(rs.SeasonTier); t != "" {
		scoreMetrics = append(scoreMetrics, standingMetric{
			LabelKey: "Tier",
			Value:    t,
		})
	}

	if !combinePointsRank {
		if rs.Rank != nil && *rs.Rank > 0 {
			scoreMetrics = append(scoreMetrics, standingMetric{
				LabelKey: "Rank",
				Value:    "#" + thousands(strconv.Itoa(*rs.Rank)),
			})
		} else if rs.RankLabel != "" {
			scoreMetrics = append(scoreMetrics, standingMetric{
				LabelKey: "Rank",
				Value:    rs.RankLabel,
			})
		}
	}

	if rs.ReportsCount != nil {
		scoreMetrics = append(scoreMetrics, standingMetric{
			LabelKey: "Platform reports",
			Value:    thousands(strconv.Itoa(*rs.ReportsCount)),
		})
	}

	if rs.MonthBounty != "" {
		scoreMetrics = append(scoreMetrics, standingMetric{
			LabelKey: "Monthly bounty",
			Value:    rs.MonthBounty,
		})
	}

	if rs.LevelCur != nil && rs.LevelMax != nil && *rs.LevelMax > 0 {
		bar := standingBar{
			LabelKey:  "Level progress",
			Prefix:    strings.TrimSpace(rs.LevelName),
			ValueText: fmt.Sprintf("%d / %d EXP", *rs.LevelCur, *rs.LevelMax),
			Min:       0,
			Max:       float64(*rs.LevelMax),
			Low:       float64(*rs.LevelMax) * 0.25,
			High:      float64(*rs.LevelMax) * 0.75,
			Optimum:   float64(*rs.LevelMax),
			Value:     math.Min(float64(*rs.LevelMax), float64(max(0, *rs.LevelCur))),
		}
		if rs.LevelExp != nil {
			bar.SuffixKey = "Total EXP"
			bar.SuffixVal = thousands(strconv.Itoa(*rs.LevelExp))
		}
		levelBar = &bar
	}

	if rs.FollowedPrograms != nil {
		scoreMetrics = append(scoreMetrics, standingMetric{
			LabelKey: "Followed programs",
			Value:    thousands(strconv.Itoa(*rs.FollowedPrograms)),
		})
	}

	if rs.AssignedPrograms != nil {
		scoreMetrics = append(scoreMetrics, standingMetric{
			LabelKey: "Assigned programs",
			Value:    thousands(strconv.Itoa(*rs.AssignedPrograms)),
		})
	}

	if platformName == "bugcrowd" && rs.AtCap != nil && *rs.AtCap {
		alertKey = "Submission allowance reached"
		alertReason = strings.TrimSpace(rs.CapReason)
	}

	return scoreMetrics, levelBar, quotaGauges, alertKey, alertReason
}

func attachBugcrowdRecovery(row *standingRow, rec *standingRecovery) {
	if rec == nil {
		return
	}
	var leftover standingRecovery
	attachedSlot := false
	attachedLift := false
	for i := range row.QuotaGauges {
		g := &row.QuotaGauges[i]
		if g.LabelKey == "Weekly remaining" && rec.SlotLabelKey != "" {
			g.SlotLabelKey = rec.SlotLabelKey
			g.SlotTooltipKey = rec.SlotTooltipKey
			g.SlotAt = rec.SlotAt
			g.SlotDisplay = rec.SlotDisplay
			g.SlotFull = rec.SlotFull
			attachedSlot = true
		}
		if g.LabelKey == "Acceptance rate" && rec.LiftLabelKey != "" {
			g.LiftLabelKey = rec.LiftLabelKey
			g.LiftAt = rec.LiftAt
			g.LiftDisplay = rec.LiftDisplay
			g.LiftRaw = rec.LiftRaw
			attachedLift = true
		}
	}
	if !attachedSlot && rec.SlotLabelKey != "" {
		leftover.SlotLabelKey = rec.SlotLabelKey
		leftover.SlotTooltipKey = rec.SlotTooltipKey
		leftover.SlotAt = rec.SlotAt
		leftover.SlotDisplay = rec.SlotDisplay
		leftover.SlotFull = rec.SlotFull
	}
	if !attachedLift && rec.LiftLabelKey != "" {
		leftover.LiftLabelKey = rec.LiftLabelKey
		leftover.LiftAt = rec.LiftAt
		leftover.LiftDisplay = rec.LiftDisplay
		leftover.LiftRaw = rec.LiftRaw
	}
	if leftover.SlotLabelKey != "" || leftover.LiftLabelKey != "" {
		row.Recovery = &leftover
	}
}

func buildBugcrowdRecovery(rs platform.ResearcherStats, bcReports []store.MyReport, zone *time.Location, now time.Time) *standingRecovery {
	var rec standingRecovery

	if t, ok := parseStandingTime(rs.WeeklyNextSlotAt); ok && t.After(now) {
		rec.SlotLabelKey = "Next quota slot"
		rec.SlotAt = t
		rec.SlotDisplay = t.In(zone).Format("01-02 15:04")
	} else if rs.WeeklyCap != nil && rs.WeeklyRemaining != nil && *rs.WeeklyCap > 0 && *rs.WeeklyRemaining < *rs.WeeklyCap {
		windowStart := now.Add(-7 * 24 * time.Hour)
		var earliest time.Time
		for _, rep := range bcReports {
			if rep.SubmittedAt.After(windowStart) && !rep.SubmittedAt.After(now) {
				if earliest.IsZero() || rep.SubmittedAt.Before(earliest) {
					earliest = rep.SubmittedAt
				}
			}
		}
		if !earliest.IsZero() {
			est := earliest.Add(7 * 24 * time.Hour)
			rec.SlotLabelKey = "Estimated next slot"
			rec.SlotTooltipKey = "Estimated from your local submissions in the last 7 days"
			rec.SlotAt = est
			rec.SlotDisplay = est.In(zone).Format("01-02 15:04")
		}
	} else if rs.WeeklyCap != nil && rs.WeeklyRemaining != nil && *rs.WeeklyCap > 0 && *rs.WeeklyRemaining >= *rs.WeeklyCap {
		rec.SlotLabelKey = "Weekly quota"
		rec.SlotFull = true
	}

	if raw := strings.TrimSpace(rs.CapLiftAt); raw != "" {
		if t, ok := parseStandingTime(raw); ok {
			if t.After(now) {
				rec.LiftLabelKey = "Next reassessment"
				rec.LiftAt = t
				rec.LiftDisplay = t.In(zone).Format("01-02 15:04")
			}
		} else {
			rec.LiftLabelKey = "Next reassessment"
			rec.LiftRaw = raw
		}
	}

	if rec.SlotLabelKey == "" && rec.LiftLabelKey == "" {
		return nil
	}
	return &rec
}

func isZeroBugcrowdCaps(rs platform.ResearcherStats) bool {
	return (rs.WeeklyCap == nil || *rs.WeeklyCap <= 0) &&
		(rs.WeeklyRemaining == nil || *rs.WeeklyRemaining <= 0) &&
		(rs.AcceptanceRate == nil || *rs.AcceptanceRate == 0) &&
		(rs.AcceptanceThreshold == nil || *rs.AcceptanceThreshold <= 0) &&
		(rs.EvaluatedCount == nil || *rs.EvaluatedCount <= 0) &&
		(rs.MinEvaluated == nil || *rs.MinEvaluated <= 0) &&
		(rs.EvaluationWindow == nil || *rs.EvaluationWindow <= 0) &&
		(rs.AtCap == nil || !*rs.AtCap) &&
		rs.CapReason == "" &&
		rs.Points == nil &&
		rs.Rank == nil
}

func trimFloat(v float64, prec int) string {
	s := strconv.FormatFloat(v, 'f', prec, 64)
	if strings.ContainsRune(s, '.') {
		s = strings.TrimRight(s, "0")
		s = strings.TrimRight(s, ".")
	}
	return s
}
