package web

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/huntqueue"
	"github.com/mdpsec/huntdeck/internal/store"
)

// queueData is the page: what to hunt today, and what is blocked and why.
// QueueCutsNeeded is the number of point-in-time cuts the backtest in
// docs/design/ai-layer.md asks for before HuntQueue may replace HuntScore.
// It is the store's number, so the page, the CLI and the docs guard cannot
// drift apart again.
const QueueCutsNeeded = store.SnapshotGoal

type queueData struct {
	Rows                []queueRowView
	Gated               []queueRowView
	ComputedAt          time.Time
	Stale               bool
	Filter              store.QueueFilter
	Platforms           []string
	ProgramClearURL     string
	Evidence            store.RankingEvaluation
	EvidenceUnavailable bool
	Coverage            store.QueueCoverage
	// BelowFloor is how many targets the rebuild left out for scoring under
	// the floor: the page says so, so a short list does not read as complete.
	BelowFloor int
	// BelowFloorUnknown says the count could not be read, so the page does not
	// imply that nothing was left out.
	BelowFloorUnknown bool
	Pager             pager
	// Total is every ranked target, not just this page: the heading said "50
	// targets" when the queue held 207.
	Total int
	// IgnoredWindow is an `added` value that did not parse: the filter was not
	// applied, and saying so is better than showing the whole queue as if it had
	// been.
	IgnoredWindow string
	// GatedTotal is how many targets the queue keeps out, however many this
	// page lists, and GatedBy breaks that down by gate.
	GatedTotal int
	// GatedUnknown says the blocked count could not be read, so the page does
	// not claim that nothing is blocked.
	GatedUnknown bool
	// NoFilter says no chip is on: only then can the page speak about the
	// whole queue rather than the part this filter keeps.
	NoFilter bool
	GatedBy  []store.QueueGate
	// Chips are the filter toggles, each keeping the others.
	Chips []queueChip
	// DefaultDiverse means the first queue view shows one representative target
	// per program. The complete target stream remains one click away.
	DefaultDiverse bool
	// ScanYes and ScanNo are how many rows the two scanned chips would show,
	// under the filters already chosen: a chip says how much it is worth.
	ScanYes int
	ScanNo  int
}

type queueTag struct {
	Class, Text, Title string
}

type queueRowView struct {
	Platform                      string
	Handle                        string
	Name                          string
	ProgramURL, ScopeURL, ScanURL string
	ManualOnly, CanHandoff        bool
	ManualTagged                  bool // the warning is already visible in the reasons column
	Kind                          string
	Value                         string
	Score                         float64
	Reasons                       []string
	Tags                          []queueTag
	// Factors is the score breakdown: what each input did to it. LossName and
	// LossPct name the factor that cost the most, for one line above the list.
	Factors  []huntqueue.Factor
	LossName string
	LossPct  int
	Gate     string // rendered reason for a gated row
}

// AccessRecordID scopes session storage to one row without writing raw
// project names, target URLs or query strings to the browser store.
func (r *queueRowView) AccessRecordID() string {
	digest := sha256.Sum256([]byte(strings.Join([]string{r.Platform, r.Handle, r.Kind, r.Value}, "\x00")))
	return hex.EncodeToString(digest[:])
}

// queuePage shows evidence-based target priorities, not a return forecast.
// It is derived data, rebuilt every
// half hour, so the page says when it was last built.
func (s *server) queuePage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := r.URL.Query()
	// The queue is a decision surface. Start with a program-diverse shortlist so
	// one large program cannot occupy the first screen. An explicit one=0 keeps
	// the complete target stream available for users who need it.
	defaultDiverse := queuePageNeedsDefaultDiversity(q)
	if defaultDiverse {
		q = q.Clone()
		q.Set("one", "1")
		r = r.Clone(ctx)
		r.URL.RawQuery = q.Encode()
	}
	// A window that does not parse is not a filter: say so rather than showing
	// the whole queue as if the filter had been applied.
	addedWindow, ignored := q.Get("added"), ""
	if addedWindow != "" {
		if _, ok := store.AddedDays(addedWindow); !ok {
			ignored, addedWindow = addedWindow, ""
		}
	}
	normalized, _ := url.ParseQuery(q.Encode())
	normalized.Set("added", addedWindow)
	filter, err := queueFilterFromQuery(normalized)
	if err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Invalid queue filters.")
		return
	}
	const perPage = 50
	page := pageFrom(r)
	// The build time comes from the table itself, not from the rows: a filter
	// that matches nothing must not look like a queue that was never built.
	view, err := s.Store.HuntQueueSnapshot(ctx, filter, perPage, (page-1)*perPage, 20)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	facets, computed := view.Facets, view.ComputedAt
	d := queueData{ComputedAt: computed, Stale: time.Since(computed) > 2*time.Hour, Filter: filter, Platforms: s.platformNames(), ScanYes: facets.ScannedYes, ScanNo: facets.ScannedNo, DefaultDiverse: defaultDiverse}
	clearProgram, _ := url.ParseQuery(q.Encode())
	clearProgram.Del("program")
	clearProgram.Del("page")
	d.ProgramClearURL = decisionURL("/queue", clearProgram, "")
	if view.CoverageError == nil {
		d.Coverage = view.Coverage
	} else {
		s.Log.WarnContext(ctx, "queue: cannot read candidate coverage", "error", view.CoverageError)
	}
	d.Chips = queueChips(q, filter, s.platformNames(), d.ScanYes, d.ScanNo, defaultDiverse)
	d.IgnoredWindow = ignored
	if evidence, err := s.rankingEvidence(ctx, s.now(ctx)); err == nil {
		d.Evidence = evidence
	} else {
		s.Log.WarnContext(ctx, "queue: cannot read ranking evidence", "error", err)
		d.EvidenceUnavailable = true
	}
	d.Pager = newPager(r, perPage, facets.Total)
	d.Total = facets.Total
	d.NoFilter = filter.Platform == "" && filter.Program == "" && filter.Kind == "" && !filter.Paying && !filter.BountyOnly && !filter.Ready && !filter.Artex && filter.Added == "" && (!filter.OnePerProgram || defaultDiverse) && filter.Scanned == ""
	d.GatedTotal = facets.GatedTotal
	for gate, n := range facets.GateCounts {
		d.GatedBy = append(d.GatedBy, store.QueueGate{Gate: gate, Count: n})
	}
	sort.Slice(d.GatedBy, func(i, j int) bool {
		if d.GatedBy[i].Count != d.GatedBy[j].Count {
			return d.GatedBy[i].Count > d.GatedBy[j].Count
		}
		return d.GatedBy[i].Gate < d.GatedBy[j].Gate
	})
	if view.GatedError != nil {
		s.Log.WarnContext(ctx, "queue: cannot read blocked targets", "error", view.GatedError)
		d.GatedUnknown = true
	}
	// The reasons arrive as message keys; the page renders them in its language.
	t := func(msg string, args ...string) string {
		out := s.T(r, msg)
		for _, a := range args {
			out = strings.Replace(out, "%s", a, 1)
		}
		return out
	}
	d.Rows = s.queueViews(r, view.Rows)
	for _, row := range view.Gated {
		// A gated row carries its gate reason, but indexing a slice that could
		// be empty is not worth a panic in a page.
		rendered := huntqueue.Render(row.Reasons, t)
		gate := row.Gate
		if len(rendered) > 0 {
			gate = rendered[0]
		}
		d.Gated = append(d.Gated, queueRowView{
			Platform: row.Platform, Handle: row.Handle, Kind: row.Kind, Value: row.Value,
			Gate: gate,
		})
	}
	if view.DroppedError == nil {
		d.BelowFloor = view.Dropped
	} else {
		// Keep an unreadable exclusion count distinct from a measured zero.
		s.Log.WarnContext(ctx, "queue: cannot read the left-out count", "error", view.DroppedError)
		d.BelowFloorUnknown = true
	}
	s.render(w, r, http.StatusOK, "queue", pageData{Title: "Hunt queue", Nav: "queue", Data: d})
}

func queuePageNeedsDefaultDiversity(q url.Values) bool {
	if q.Has("one") {
		return false
	}
	for _, key := range []string{"platform", "program", "kind", "paying", "bounty", "ready", "artex", "added", "scanned"} {
		if q.Get(key) != "" {
			return false
		}
	}
	return true
}

// queueViews renders queue rows for a page: reasons translated, the "nothing to
// arrange" default dropped because it is noise on every row.
func (s *server) queueViews(r *http.Request, rows []store.HuntQueueRow) []queueRowView {
	t := func(msg string, args ...string) string {
		out := s.T(r, msg)
		for _, a := range args {
			out = strings.Replace(out, "%s", a, 1)
		}
		return out
	}
	out := make([]queueRowView, 0, len(rows))
	for _, row := range rows {
		manualOnly := slices.ContainsFunc(row.Reasons, func(reason huntqueue.Reason) bool {
			return reason.Key == "automation banned: hand testing only" || reason.Key == "AI agents prohibited by program policy"
		})
		manualTagged := false
		kept := make([]huntqueue.Reason, 0, len(row.Reasons))
		for _, reason := range row.Reasons {
			if reason.Key == "automation banned: hand testing only" {
				manualTagged = true
			}
			if reason.Key != "nothing to arrange: start now" {
				kept = append(kept, reason)
			}
		}
		loss := biggestLoss(row.Factors)
		out = append(out, queueRowView{
			Platform: row.Platform, Handle: row.Handle, Name: row.Name, Kind: row.Kind, Value: row.Value,
			ProgramURL: decisionURL("/programs/"+url.PathEscape(row.Platform)+"/"+url.PathEscape(row.Handle), url.Values{}, r.URL.RequestURI()),
			ScopeURL:   decisionURL("/programs/"+url.PathEscape(row.Platform)+"/"+url.PathEscape(row.Handle), url.Values{"tab": {"scope"}, "target": {row.Value}, "target_kind": {row.Kind}}, r.URL.RequestURI()) + "#scope",
			ScanURL:    decisionURL("/scan", url.Values{"program": {row.Platform + "/" + row.Handle}, "target": {row.Value}}, r.URL.RequestURI()),
			Score:      row.Score, Reasons: huntqueue.Render(kept, t), Tags: queueTags(row.Reasons, t), Factors: row.Factors, LossName: loss.Name, LossPct: loss.Pct,
			ManualTagged: manualTagged,
			ManualOnly:   manualOnly, CanHandoff: !manualOnly && slices.Contains([]string{"wildcard", "domain", "url", "ip", "cidr"}, row.Kind),
		})
	}
	return out
}

// queueTags maps huntqueue reason keys to compact semantic pills for Dashboard
// and Queue rows, omitting verbose defaults and repeated coverage boilerplate.
func queueTags(reasons []huntqueue.Reason, t func(string, ...string) string) []queueTag {
	tags := make([]queueTag, 0, len(reasons))
	for _, r := range reasons {
		switch r.Key {
		case "already scanned: the scanner finished it":
			tags = append(tags, queueTag{Class: "tag-scan", Text: t("Scanned"), Title: t(r.Key, r.Args...)})
		case "the scanner is on it now":
			tags = append(tags, queueTag{Class: "tag-scan", Text: t("Scanning"), Title: t(r.Key, r.Args...)})
		case "the scanner failed on it: hand it over again":
			tags = append(tags, queueTag{Class: "tag-warn", Text: t("Scan failed"), Title: t(r.Key, r.Args...)})
		case "the scanner no longer has it: hand it over again":
			tags = append(tags, queueTag{Class: "tag-warn", Text: t("Scan missing"), Title: t(r.Key, r.Args...)})
		case "already handed to the scanner":
			tags = append(tags, queueTag{Class: "tag-scan", Text: t("Handed off"), Title: t(r.Key, r.Args...)})

		case "pays up to $%s":
			tags = append(tags, queueTag{Class: "tag-money", Text: t("Up to $%s", r.Args...), Title: t(r.Key, r.Args...)})
		case "program-wide ceiling $%s: target reward unconfirmed":
			tags = append(tags, queueTag{Class: "tag-money-est", Text: t("Program max $%s", r.Args...), Title: t("Program-wide ceiling; target-specific tier unconfirmed")})
		case "this target is not bounty-eligible":
			tags = append(tags, queueTag{Class: "tag-note", Text: t("No bounty"), Title: t(r.Key, r.Args...)})
		case "no monetary reward is documented for this target":
			tags = append(tags, queueTag{Class: "tag-note", Text: t("No cash reward"), Title: t(r.Key, r.Args...)})
		case "reward currency is unsupported: no USD estimate":
			tags = append(tags, queueTag{Class: "tag-note", Text: t("Non-USD"), Title: t(r.Key, r.Args...)})
		case "target reward is unknown":
			tags = append(tags, queueTag{Class: "tag-note", Text: t("Reward unknown"), Title: t(r.Key, r.Args...)})

		case "target added %s days ago":
			if len(r.Args) > 0 && r.Args[0] == "0" {
				tags = append(tags, queueTag{Class: "tag-fresh", Text: t("Added today"), Title: t(r.Key, r.Args...)})
			} else {
				tags = append(tags, queueTag{Class: "tag-fresh", Text: t("%sd ago", r.Args...), Title: t(r.Key, r.Args...)})
			}
		case "target date is in the future: freshness is unknown":
			tags = append(tags, queueTag{Class: "tag-note", Text: t("Date unknown"), Title: t(r.Key, r.Args...)})

		case "accepted in a median of %s days":
			tags = append(tags, queueTag{Class: "tag-speed", Text: t("~%sd triage", r.Args...), Title: t(r.Key, r.Args...)})
		case "below minimum signal %s: trial reports only":
			tags = append(tags, queueTag{Class: "tag-warn", Text: t("Signal < %s", r.Args...), Title: t(r.Key, r.Args...)})
		case "opted out of %s platform standards":
			tags = append(tags, queueTag{Class: "tag-warn", Text: t("%s std opt-outs", r.Args...), Title: t(r.Key, r.Args...)})
		case "only high and critical severities pay bounties":
			tags = append(tags, queueTag{Class: "tag-note", Text: t("High/Crit only"), Title: t(r.Key, r.Args...)})
		case "no payouts recorded in the last 90 days":
			tags = append(tags, queueTag{Class: "tag-warn", Text: t("$0 / 90d"), Title: t(r.Key, r.Args...)})
		case "triaged in about %s days":
			tags = append(tags, queueTag{Class: "tag-speed", Text: t("~%sd triage", r.Args...), Title: t(r.Key, r.Args...)})
		case "validated in about %s days":
			tags = append(tags, queueTag{Class: "tag-speed", Text: t("~%sd validate", r.Args...), Title: t(r.Key, r.Args...)})
		case "first response in about %s days":
			tags = append(tags, queueTag{Class: "tag-speed", Text: t("~%sd reply", r.Args...), Title: t(r.Key, r.Args...)})
		case "%s reports in 90 days over %s assets":
			tags = append(tags, queueTag{Class: "tag-crowd", Text: t("%s / %s (90d)", r.Args...), Title: t(r.Key, r.Args...)})
		case "%s hunters over %s assets":
			tags = append(tags, queueTag{Class: "tag-crowd", Text: t("%s hunters / %s", r.Args...), Title: t(r.Key, r.Args...)})
		case "your history here: %s valid of %s reports":
			tags = append(tags, queueTag{Class: "tag-note", Text: t("You: %s/%s", r.Args...), Title: t(r.Key, r.Args...)})
		case "acceptance speed not published: platform median used":
			continue

		case "%s disclosures over %s assets: expect duplicates":
			tags = append(tags, queueTag{Class: "tag-crowd", Text: t("%s / %s disclosed", r.Args...), Title: t(r.Key, r.Args...)})
		case "disclosure coverage is incomplete: absence is not low competition":
			continue

		case "automation banned: hand testing only":
			tags = append(tags, queueTag{Class: "tag-warn", Text: t("Manual only"), Title: t(r.Key, r.Args...)})
		case "AI agents prohibited by program policy":
			tags = append(tags, queueTag{Class: "tag-warn", Text: t("AI banned"), Title: t(r.Key, r.Args...)})
		case "bounties temporarily paused or capped at token amounts":
			tags = append(tags, queueTag{Class: "tag-warn", Text: t("Paused cap"), Title: t(r.Key, r.Args...)})
		case "phone number, SMS OTP or messenger login required":
			tags = append(tags, queueTag{Class: "tag-warn", Text: t("Phone / OTP"), Title: t(r.Key, r.Args...)})
		case "coupon or manual credential request required":
			tags = append(tags, queueTag{Class: "tag-warn", Text: t("Coupon / req"), Title: t(r.Key, r.Args...)})
		case "paid subscription required to test":
			tags = append(tags, queueTag{Class: "tag-warn", Text: t("Paid plan"), Title: t(r.Key, r.Args...)})
		case "CAPTCHA, Turnstile or bot challenge in login flow":
			tags = append(tags, queueTag{Class: "tag-warn", Text: t("CAPTCHA / bot"), Title: t(r.Key, r.Args...)})
		case "static content or marketing path: narrow business logic surface":
			tags = append(tags, queueTag{Class: "tag-note", Text: t("Static / blog"), Title: t(r.Key, r.Args...)})
		case "staging or testnet target: check impact and bounty cap":
			tags = append(tags, queueTag{Class: "tag-warn", Text: t("Staging / testnet"), Title: t(r.Key, r.Args...)})
		case "WebSocket-only endpoint: check HTTP evidence support":
			tags = append(tags, queueTag{Class: "tag-warn", Text: t("WS only"), Title: t(r.Key, r.Args...)})
		case "verified payouts in the last 90 days":
			tags = append(tags, queueTag{Class: "tag-money", Text: t("Paid in 90d"), Title: t(r.Key, r.Args...)})
		case "2+ test accounts held":
			tags = append(tags, queueTag{Class: "tag-fresh", Text: t("2+ creds held"), Title: t(r.Key, r.Args...)})
		case "self-service signup and sandbox/API available":
			tags = append(tags, queueTag{Class: "tag-fresh", Text: t("Self-signup + API"), Title: t(r.Key, r.Args...)})
		case "self-service account registration":
			tags = append(tags, queueTag{Class: "tag-fresh", Text: t("Self-signup"), Title: t(r.Key, r.Args...)})
		case "new root domain: edge or acquired surface":
			tags = append(tags, queueTag{Class: "tag-fresh", Text: t("New root"), Title: t(r.Key, r.Args...)})
		case "regional gateway shard":
			tags = append(tags, queueTag{Class: "tag-warn", Text: t("Regional shard"), Title: t(r.Key, r.Args...)})
		case "internal or private-network address: VPN or lab access required":
			tags = append(tags, queueTag{Class: "tag-warn", Text: t("Private net"), Title: t(r.Key, r.Args...)})
		case "third-party store or repository listing: narrow host scope":
			tags = append(tags, queueTag{Class: "tag-note", Text: t("3rd-party listing"), Title: t(r.Key, r.Args...)})
		case "typical payout $%s despite $%s ceiling":
			if len(r.Args) >= 1 {
				tags = append(tags, queueTag{Class: "tag-warn", Text: t("~$%s typical", r.Args[:1]...), Title: t(r.Key, r.Args...)})
			}
		case "covered by program wildcard":
			tags = append(tags, queueTag{Class: "tag-note", Text: t("Under wildcard"), Title: t(r.Key, r.Args...)})
		case "mature heavily hunted program":
			tags = append(tags, queueTag{Class: "tag-crowd", Text: t("Mature giant"), Title: t(r.Key, r.Args...)})
		case "low report acceptance rate: high duplicate risk":
			tags = append(tags, queueTag{Class: "tag-warn", Text: t("High dup rate"), Title: t(r.Key, r.Args...)})
		case "matches your valid report profile: auth, access control & API":
			tags = append(tags, queueTag{Class: "tag-fresh", Text: t("Fits your profile"), Title: t(r.Key, r.Args...)})
		case "credentials have to be requested":
			tags = append(tags, queueTag{Class: "tag-warn", Text: t("Needs creds"), Title: t(r.Key, r.Args...)})
		case "identity verification required":
			tags = append(tags, queueTag{Class: "tag-warn", Text: t("ID verified"), Title: t(r.Key, r.Args...)})
		case "application required before testing":
			tags = append(tags, queueTag{Class: "tag-warn", Text: t("Apply first"), Title: t(r.Key, r.Args...)})
		case "EEA residency required":
			tags = append(tags, queueTag{Class: "tag-warn", Text: t("EEA only"), Title: t(r.Key, r.Args...)})
		case "background check required":
			tags = append(tags, queueTag{Class: "tag-warn", Text: t("Cleared only"), Title: t(r.Key, r.Args...)})
		case "minimum signal %s required":
			tags = append(tags, queueTag{Class: "tag-warn", Text: t("Signal ≥ %s", r.Args...), Title: t(r.Key, r.Args...)})
		case "check the program's access requirements before testing":
			tags = append(tags, queueTag{Class: "tag-warn", Text: t("Check access"), Title: t(r.Key, r.Args...)})
		case "access requirements are unknown: check the program first":
			tags = append(tags, queueTag{Class: "tag-note", Text: t("Check rules"), Title: t("Access or testing rules were not published; review the program page before testing")})
		case "no additional access requirements are recorded", "nothing to arrange: start now":
			continue

		default:
			tags = append(tags, queueTag{Class: "tag-note", Text: t(r.Key, r.Args...)})
		}
	}
	return tags
}

// queueChip is one filter chip: its label, the address that toggles it, and
// whether it is on. The addresses keep the other filters, so two chips can be
// combined (the links used to reset everything else).
type queueChip struct {
	Label string
	Href  string
	On    bool
	// Clear marks the one chip that drops every filter.
	Clear bool
	// Count, when HasCount, is how many rows the chip would show: a filter that
	// does not say how much it hides is a click into the dark.
	Count    int
	HasCount bool
}

func queueChips(q url.Values, f store.QueueFilter, platforms []string, scanYes, scanNo int, implicitOne bool) []queueChip {
	with := func(key, value string) string {
		v := url.Values{}
		for k, vals := range q {
			if k == "page" || k == key {
				continue
			}
			v[k] = vals
		}
		// Keep an explicit one=0 so the page-level default does not immediately
		// turn itself back on after the user clicks the active chip.
		if value != "" && (value != "0" || key == "one") {
			v.Set(key, value)
		}
		if enc := v.Encode(); enc != "" {
			return "/queue?" + enc
		}
		return "/queue"
	}
	toggle := func(key, current, on, off string) string {
		if current == on {
			return with(key, off)
		}
		return with(key, on)
	}
	var chips []queueChip
	if f.Program == "" {
		chips = append(chips, queueChip{Label: "All platforms", Href: with("platform", ""), On: f.Platform == ""})
	}
	chips = append(chips, []queueChip{
		{Label: "Metadata match", Href: toggle("ready", boolParam(f.Ready), "1", ""), On: f.Ready},
		{Label: "ARTEX criteria", Href: toggle("artex", boolParam(f.Artex), "1", ""), On: f.Artex},
		{Label: "Paying programs", Href: toggle("paying", boolParam(f.Paying), "1", ""), On: f.Paying},
		{Label: "Bounty-eligible targets", Href: toggle("bounty", boolParam(f.BountyOnly), "1", ""), On: f.BountyOnly},
		{Label: "Added in 7 days", Href: toggle("added", f.Added, "7d", ""), On: f.Added == "7d"},
		{Label: "One per program", Href: toggle("one", boolParam(f.OnePerProgram), "1", ""), On: f.OnePerProgram},
		// The scanner's side of the queue: with hundreds handed over, "which of
		// these has it already taken" has to be answerable from the page.
		{Label: "Already handed over", Href: toggle("scanned", f.Scanned, "yes", ""), On: f.Scanned == "yes", Count: scanYes, HasCount: true},
		{Label: "Not handed over yet", Href: toggle("scanned", f.Scanned, "no", ""), On: f.Scanned == "no", Count: scanNo, HasCount: true},
	}...)
	if f.Program == "" {
		for _, p := range platforms {
			chips = append(chips, queueChip{Label: p, Href: with("platform", p), On: f.Platform == p})
		}
	}
	// One way back out: several chips can be on at once, and turning each off to
	// clear the page is the kind of small chore that makes filters feel heavy.
	if f.Platform != "" || f.Program != "" || f.Kind != "" || f.Scanned != "" || f.Paying || f.BountyOnly || f.Ready || f.Artex || f.Added != "" || (f.OnePerProgram && !implicitOne) {
		chips = append(chips, queueChip{Label: "Clear filters", Href: "/queue", Clear: true})
	}
	return chips
}

func boolParam(b bool) string {
	if b {
		return "1"
	}
	return ""
}

// queueLoss names the factor that cost a row the most: the one to look at first
// when the score is lower than expected.
type queueLoss struct {
	Name string
	Pct  int
}

func biggestLoss(factors []huntqueue.Factor) queueLoss {
	best := queueLoss{}
	for _, f := range factors {
		if f.Name == "personal" {
			continue // a prior on the reader, not a property of the target
		}
		pct := int((1-f.Effect)*100 + 0.5)
		if pct > best.Pct {
			best = queueLoss{Name: f.Name, Pct: pct}
		}
	}
	return best
}

// queueChipLabels are the chips whose label is interface copy rather than a
// platform's name. The template used to list them one by one in an if-chain, and
// a chip added later fell through to the platform label and printed in English -
// which is what happened to the two scanned chips.
var queueChipLabels = map[string]bool{
	"All platforms":           true,
	"Metadata match":          true,
	"ARTEX criteria":          true,
	"Paying programs":         true,
	"Bounty-eligible targets": true,
	"Added in 7 days":         true,
	"One per program":         true,
	"Already handed over":     true,
	"Not handed over yet":     true,
	// Clear filters renders through its own branch in the template, but it is copy
	// the catalog carries all the same: listing it keeps the guard honest about
	// what a fixed chip label is.
	"Clear filters": true,
}

// isQueueChipLabel says whether a chip's label is copy the catalog carries.
func isQueueChipLabel(label string) bool { return queueChipLabels[label] }
