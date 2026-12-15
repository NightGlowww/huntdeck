package reports

import (
	"math"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/store"
)

// How a duplicate's original was rated against what the duplicate was
// submitted as (OriginalVersus).
const (
	OriginalLower  = "lower"
	OriginalSame   = "same"
	OriginalHigher = "higher"
	OriginalNone   = "none" // the original is rated None
	OriginalNA     = "na"   // the original isn't rated (N/A)
)

// OriginalSeverity is a duplicate's original's severity as the API and
// pages show it: OriginalNA where the platform shows it unrated, else its
// severity ("" when it isn't known).
func OriginalSeverity(r store.MyReport) string {
	o := r.Original
	if o == nil {
		return ""
	}
	if o.Severity == "" && o.SeverityFrom != "" {
		return OriginalNA
	}
	return o.Severity
}

// SubmittedAs is the severity a report was submitted as, to compare with
// its original's: on Bugcrowd the default priority of the VRT entry
// submitted, where it's known, else the submitted severity.
func SubmittedAs(r store.MyReport) string {
	if r.VRT != nil && r.VRT.SubmittedSeverity != "" {
		return r.VRT.SubmittedSeverity
	}
	return r.SubmittedSeverity
}

// OriginalVersus compares a duplicate's original's severity with the one
// the duplicate was submitted as (SubmittedAs): OriginalLower,
// OriginalSame, OriginalHigher, OriginalNone or OriginalNA when the
// original is rated None or not rated (its own answers, not "lower"), or
// "" when either isn't known.
func OriginalVersus(r store.MyReport) string {
	o := r.Original
	if r.State != platform.ReportDuplicate || o == nil {
		return ""
	}
	switch OriginalSeverity(r) {
	case platform.SeverityNone:
		return OriginalNone
	case OriginalNA:
		return OriginalNA
	}
	orig, mine := SeverityRank(o.Severity), SeverityRank(SubmittedAs(r))
	switch {
	case orig == 0 || mine == 0:
		return ""
	case orig < mine:
		return OriginalLower
	case orig > mine:
		return OriginalHigher
	}
	return OriginalSame
}

// How triage moved a report's Bugcrowd VRT entry (VRTChange).
const (
	VRTLowered = "lowered"
	VRTRaised  = "raised"
	VRTKept    = "kept"
)

// VRTChange compares the severity a report's VRT gives now with the one
// it was submitted with: VRTLowered, VRTRaised, VRTKept, or "" when
// either isn't known.
func VRTChange(r store.MyReport) string {
	if r.VRT == nil {
		return ""
	}
	was, now := SeverityRank(r.VRT.SubmittedSeverity), SeverityRank(r.VRT.NowSeverity)
	switch {
	case was == 0 || now == 0:
		return ""
	case now < was:
		return VRTLowered
	case now > was:
		return VRTRaised
	}
	return VRTKept
}

// DuplicateOfURL is the address of the report a duplicate duplicates: the
// user's own report's, or where the platform has one for it (HackerOne's
// report page; Intigriti's, in the duplicate's program). "" otherwise.
func DuplicateOfURL(r store.MyReport) string {
	if r.OriginalURL != "" {
		return r.OriginalURL
	}
	id := strings.TrimSpace(r.DuplicateOf)
	if id == "" || strings.ContainsAny(id, "/?#") {
		return ""
	}
	switch r.Platform {
	case "hackerone":
		if _, err := strconv.ParseUint(id, 10, 64); err == nil {
			return "https://hackerone.com/reports/" + id
		}
	case "intigriti":
		const base = "https://app.intigriti.com/researcher/submissions/"
		if rest, ok := strings.CutPrefix(r.URL, base); ok {
			if program, _, ok := strings.Cut(rest, "/"); ok && program != "" {
				return base + program + "/" + url.PathEscape(id)
			}
		}
	}
	return ""
}

// DaysBehind is how many whole days after the original a duplicate was
// submitted, or nil when the original's submission isn't known.
func DaysBehind(r store.MyReport) *int {
	if r.Original == nil || r.Original.SubmittedAt == nil {
		return nil
	}
	d := int(math.Floor(r.SubmittedAt.Sub(*r.Original.SubmittedAt).Hours() / 24))
	return &d
}

// Originals compares duplicates with their originals: all of them, by
// platform and by the severity they were submitted as.
type Originals struct {
	All        OriginalsRow
	Platforms  []OriginalsRow // most duplicates first
	Severities []OriginalsRow // critical to none, then not known ("")
}

// OriginalsRow counts one group's duplicates by how their originals were
// rated against them; Unknown are those where either severity isn't known.
type OriginalsRow struct {
	Key                                    string
	Duplicates                             int
	Lower, Same, Higher, None, NA, Unknown int
	DaysBehind                             Stat // in days, of those whose original's date is known
	daysBehind                             []float64
}

// Known is how many of the group's duplicates were compared.
func (r OriginalsRow) Known() int { return r.Lower + r.Same + r.Higher + r.None + r.NA }

func (r *OriginalsRow) add(rep store.MyReport) {
	r.Duplicates++
	switch OriginalVersus(rep) {
	case OriginalLower:
		r.Lower++
	case OriginalSame:
		r.Same++
	case OriginalHigher:
		r.Higher++
	case OriginalNone:
		r.None++
	case OriginalNA:
		r.NA++
	default:
		r.Unknown++
	}
	if d := DaysBehind(rep); d != nil {
		r.daysBehind = append(r.daysBehind, float64(*d))
	}
}

func analyseOriginals(rs []store.MyReport) Originals {
	var o Originals
	plats := map[string]*OriginalsRow{}
	sevs := map[string]*OriginalsRow{}
	for _, r := range rs {
		if r.State != platform.ReportDuplicate {
			continue
		}
		o.All.add(r)
		for _, g := range []struct {
			m   map[string]*OriginalsRow
			key string
		}{{plats, r.Platform}, {sevs, SubmittedAs(r)}} {
			row := g.m[g.key]
			if row == nil {
				row = &OriginalsRow{Key: g.key}
				g.m[g.key] = row
			}
			row.add(r)
		}
	}
	o.All.DaysBehind = stat(o.All.daysBehind)
	for _, row := range plats {
		row.DaysBehind = stat(row.daysBehind)
		o.Platforms = append(o.Platforms, *row)
	}
	slices.SortFunc(o.Platforms, func(a, b OriginalsRow) int {
		if a.Duplicates != b.Duplicates {
			return b.Duplicates - a.Duplicates
		}
		return strings.Compare(a.Key, b.Key)
	})
	keys := make([]string, 0, len(Severities)+1)
	for _, s := range Severities {
		keys = append(keys, s.Key)
	}
	for _, k := range append(keys, "") {
		if row := sevs[k]; row != nil {
			row.DaysBehind = stat(row.daysBehind)
			o.Severities = append(o.Severities, *row)
		}
	}
	return o
}
