package web

import (
	"math"
	"time"

	"github.com/mdpsec/huntdeck/internal/reports"
	"github.com/mdpsec/huntdeck/internal/store"
)

// A duplicate's original in the reports API: what the platform showed
// about the report it duplicates, or the user's own report when it's one
// of theirs; and a Bugcrowd report's VRT entry as submitted and now.
type apiReportOriginal struct {
	DuplicateOfURL         string     `json:"duplicate_of_url" doc:"The address of the report this duplicates: your own report's when it's one of yours, else HackerOne's report page or Intigriti's submission page (which only its author and the program may open). Empty when there's none (Bugcrowd shows no ID)."`
	DuplicateOfOwn         *int64     `json:"duplicate_of_report_id" doc:"The HuntDeck ID of the report this duplicates, when it's one of yours: the original_ fields then come from it."`
	OriginalSeverity       string     `json:"original_severity" enum:",critical,high,medium,low,none,na" doc:"The original's severity: na where the platform shows it unrated (N/A), empty when it isn't known."`
	OriginalSeveritySource string     `json:"original_severity_source" enum:",platform,bug_type,triage,screenshot,own_report" doc:"Where original_severity came from: platform (HackerOne shows it), bug_type (the default priority of the VRT entry Bugcrowd names for it, which triage moves the duplicate to), triage (Bugcrowd, where that entry's priority varies: the priority triage set on the duplicate as it marked it), screenshot (entered from a reading of the platform's page), own_report (the original is one of your reports), or empty when it isn't known."`
	OriginalCVSS           *float64   `json:"original_cvss" doc:"The original's CVSS score, when the platform shows one."`
	OriginalSubmittedAt    *time.Time `json:"original_submitted_at" doc:"When the original was submitted."`
	DaysBehind             *int       `json:"days_behind" doc:"How many whole days after the original this one was submitted."`
	OriginalState          string     `json:"original_state" enum:",new,triaged,accepted,resolved,accepted_risk,duplicate,informative,not_applicable,out_of_scope,spam" doc:"The original's state as HuntDeck names states, when the platform shows it (HackerOne, or your own report). Bugcrowd and Intigriti don't."`
	OriginalBounty         *float64   `json:"original_bounty" doc:"What the original earned, in original_bounty_currency: known only when it's one of your reports (no platform shows another hunter's bounty); 0 when it earned nothing."`
	OriginalBountyCurrency string     `json:"original_bounty_currency" doc:"The currency of original_bounty (USD where its payments were in several)."`
	OriginalTitle          string     `json:"original_title" doc:"The original's title, where the platform shows it to you (Bugcrowd)."`
	OriginalVRT            string     `json:"original_vrt" doc:"The last part of the original's VRT entry, as Bugcrowd names it (\"Over HTTP\")."`
	OriginalTarget         string     `json:"original_target" doc:"The target the original was filed against, as Bugcrowd shows it."`
	OriginalVersus         string     `json:"original_versus" enum:",lower,same,higher,none,na" doc:"The original's severity against the one this was submitted as (on Bugcrowd, submitted_vrt_severity where it's known, else submitted_severity): lower, same, higher, none (the original is rated None), na (it's unrated), or empty when either isn't known."`
	SubmittedVRT           string     `json:"submitted_vrt" doc:"Bugcrowd: the VRT entry the report was submitted with (\"Category > Subcategory > Variant\"; its ID path when the taxonomy no longer has it)."`
	SubmittedVRTSeverity   string     `json:"submitted_vrt_severity" enum:",critical,high,medium,low,none" doc:"Bugcrowd: the default priority of submitted_vrt (P1 critical to P5 none), empty when it has none."`
	VRT                    string     `json:"vrt" doc:"Bugcrowd: the report's VRT entry now."`
	VRTSeverity            string     `json:"vrt_severity" enum:",critical,high,medium,low,none" doc:"Bugcrowd: the report's priority now (or its VRT entry's default while it has none)."`
	VRTChange              string     `json:"vrt_change" enum:",lowered,raised,kept" doc:"How vrt_severity compares with submitted_vrt_severity, empty when either isn't known."`
}

func reportOriginalJSON(r store.MyReport) apiReportOriginal {
	out := apiReportOriginal{DuplicateOfURL: reports.DuplicateOfURL(r), DuplicateOfOwn: r.OriginalID, DaysBehind: reports.DaysBehind(r),
		OriginalSeverity: reports.OriginalSeverity(r), OriginalVersus: reports.OriginalVersus(r), VRTChange: reports.VRTChange(r)}
	if o := r.Original; o != nil {
		out.OriginalSeveritySource, out.OriginalCVSS = o.SeverityFrom, o.CVSS
		out.OriginalSubmittedAt, out.OriginalState = o.SubmittedAt, o.State
		out.OriginalBounty, out.OriginalBountyCurrency = o.Bounty, o.BountyCurrency
		out.OriginalTitle, out.OriginalVRT, out.OriginalTarget = o.Title, o.VRT, o.Target
	}
	if v := r.VRT; v != nil {
		out.SubmittedVRT, out.SubmittedVRTSeverity, out.VRT, out.VRTSeverity = v.Submitted, v.SubmittedSeverity, v.Now, v.NowSeverity
	}
	return out
}

// apiAnalyticsOriginals compares the range's duplicates with their
// originals.
type apiAnalyticsOriginals struct {
	All        apiOriginalsRow   `json:"all"`
	Platforms  []apiOriginalsRow `json:"platforms"`
	Severities []apiOriginalsRow `json:"severities"` // by the severity submitted as; "" for not known
}

type apiOriginalsRow struct {
	Key              string   `json:"key" doc:"The platform, or the severity submitted as (empty for not known)."`
	Duplicates       int      `json:"duplicates"`
	Lower            int      `json:"original_lower" doc:"Duplicates whose original is rated lower than they were submitted as."`
	Same             int      `json:"original_same"`
	Higher           int      `json:"original_higher"`
	None             int      `json:"original_none" doc:"Duplicates whose original is rated None."`
	NA               int      `json:"original_na" doc:"Duplicates whose original is unrated (N/A)."`
	Unknown          int      `json:"not_known" doc:"Duplicates where either severity isn't known."`
	DaysBehindMedian *float64 `json:"days_behind_median" doc:"The median of days_behind, null when no original's submission is known."`
}

func originalsRowJSON(r reports.OriginalsRow) apiOriginalsRow {
	out := apiOriginalsRow{r.Key, r.Duplicates, r.Lower, r.Same, r.Higher, r.None, r.NA, r.Unknown, nil}
	if r.DaysBehind.N > 0 {
		m := math.Round(r.DaysBehind.Median*10) / 10
		out.DaysBehindMedian = &m
	}
	return out
}

func originalsJSON(o reports.Originals) apiAnalyticsOriginals {
	out := apiAnalyticsOriginals{All: originalsRowJSON(o.All), Platforms: []apiOriginalsRow{}, Severities: []apiOriginalsRow{}}
	for _, r := range o.Platforms {
		out.Platforms = append(out.Platforms, originalsRowJSON(r))
	}
	for _, r := range o.Severities {
		out.Severities = append(out.Severities, originalsRowJSON(r))
	}
	return out
}
