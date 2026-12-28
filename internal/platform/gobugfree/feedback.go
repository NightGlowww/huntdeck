package gobugfree

import (
	"encoding/json"
	"path"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/mdpsec/huntdeck/internal/platform"
	"golang.org/x/net/html"
)

// Only read labelled metadata outside the submission and activity feed. The
// user's write-up must never be mistaken for a platform decision.
func readFeedbackHTML(root *html.Node, d *reportDetailJSON) {
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type != html.ElementNode || hasAnyAttr(n, "data-report-section", "data-activity-feed", "data-feed-entry", "data-prose-editor", "data-internal", "data-private") {
			return
		}
		switch n.Data {
		case "script", "style", "noscript", "svg", "template", "textarea", "form", "pre", "code":
			return
		}
		for _, k := range []string{"rejection-category", "rejection-reason", "triage-mode", "rating-feedback"} {
			if val, ok := attrValue(n, "data-"+k); ok {
				if val == "" {
					val = collapseSpaces(inlineText(n))
				}
				d.setFeedback(strings.ReplaceAll(k, "-", " "), val)
			}
		}
		// A <dt>/<dd> pair, a table row, and the two spans in the compact
		// details view all carry the same label and adjacent value.
		if next := nextField(n); next != nil && n.FirstChild != nil {
			if label := strings.ToLower(strings.TrimRight(collapseSpaces(inlineText(n)), ": ")); utf8.RuneCountInString(label) < 32 {
				switch label {
				case "rejection category", "rejection reason", "triage mode", "feedback", "rating feedback", "points", "severity", "claimed severity", "decided severity", "cvss score", "rating justification":
					d.setFeedback(label, collapseSpaces(inlineText(next)))
				}
			}
		}
		if d.RejectionReason == "" && !hasAttr(n, "data-report-detail") && findAttr(n, "data-report-section") == nil && findAttr(n, "data-activity-feed") == nil {
			txt := collapseSpaces(inlineText(n))
			low := strings.ToLower(txt)
			if strings.HasPrefix(low, "this report was rejected") || strings.HasPrefix(low, "your report was rejected") || hasClass(n, "gbf-rejection-reason") {
				d.setFeedback("rejection reason", txt)
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(root)
}

func nextField(n *html.Node) *html.Node {
	for p := n.NextSibling; p != nil; p = p.NextSibling {
		if p.Type == html.ElementNode {
			if hasAnyAttr(p, "data-activity-feed", "data-feed-entry", "data-report-section", "data-internal", "data-private") || findAttr(p, "data-report-section") != nil {
				return nil
			}
			return p
		}
	}
	return nil
}

func (d *reportDetailJSON) setFeedback(label, val string) {
	val = platform.TrimEventBody(val)
	if val == "" {
		return
	}
	switch label {
	case "rejection category":
		d.RejectionCategory = firstNonEmpty(d.RejectionCategory, val)
	case "rejection reason":
		d.RejectionReason = firstNonEmpty(d.RejectionReason, val)
	case "triage mode":
		d.TriageMode = firstNonEmpty(d.TriageMode, val)
	case "rating feedback", "feedback":
		d.Feedback = firstNonEmpty(d.Feedback, val)
	case "points":
		if n, err := strconv.Atoi(val); err == nil {
			d.Points = &n
		}
	case "cvss score":
		if score, err := strconv.ParseFloat(val, 64); err == nil && score >= 0 && score <= 10 {
			d.CVSSScore = &score
		}
	case "claimed severity", "decided severity", "severity", "rating justification":
		if d.StructuredContent == nil {
			d.StructuredContent = &reportStructuredContentJSON{}
		}
		sc := d.StructuredContent
		sev := mapReportSeverity(strings.TrimSpace(strings.Split(val, "(")[0]))
		switch {
		case label == "rating justification":
			if sc.Decided == nil {
				sc.Decided = &reportAssessmentJSON{}
			}
			sc.Decided.Justification = val
		case sev == "":
			return
		case label == "claimed severity" || strings.Contains(strings.ToLower(val), "claimed"):
			sc.Submitted = &reportAssessmentJSON{Severity: sev}
		case label == "decided severity" || strings.Contains(strings.ToLower(val), "decided"):
			if sc.Decided == nil {
				sc.Decided = &reportAssessmentJSON{}
			}
			sc.Decided.Severity = sev
		}
	}
}

// The feed sometimes omits a zone. Apply Zurich time only with a matching
// anchor in the same response. Explicit offsets are always authoritative.
func alignReportTimes(d *reportDetailJSON, submitted time.Time) {
	if submitted.IsZero() {
		return
	}
	loc, err := time.LoadLocation("Europe/Zurich")
	if err != nil {
		return
	}
	wallUTC := func(t time.Time) time.Time {
		return time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), 0, loc).UTC()
	}
	match := false
	for _, a := range d.Activity {
		if a.localWallTime && strings.EqualFold(a.Kind, "submitted") {
			if at := parseTime(a.At); at != nil && wallUTC(*at).Equal(submitted.Truncate(time.Minute)) {
				match = true
			}
		}
	}
	if !match {
		return
	}
	for i, a := range d.Activity {
		if a.localWallTime {
			if at := parseTime(a.At); at != nil {
				d.Activity[i].At = wallUTC(*at).Format(time.RFC3339)
			}
		}
	}
}

type attachmentJSON struct {
	Name        string `json:"name"`
	FileName    string `json:"fileName"`
	ContentType string `json:"contentType"`
	MIMEType    string `json:"mimeType"`
	Size        *int64 `json:"size"`
	SizeBytes   *int64 `json:"sizeBytes"`
	Private     bool   `json:"private"`
	IsPrivate   bool   `json:"isPrivate"`
	Internal    bool   `json:"internal"`
	IsInternal  bool   `json:"isInternal"`
	Visibility  string `json:"visibility"`
}

func attachmentMetadata(raw json.RawMessage) []platform.ReportAttachment {
	var items []attachmentJSON
	if len(raw) == 0 || json.Unmarshal(raw, &items) != nil {
		return nil
	}
	var out []platform.ReportAttachment
	for _, it := range items {
		if isInternalReportNote(it.Internal, it.IsInternal, it.Private || it.IsPrivate, it.Visibility, "") {
			continue
		}
		name := firstNonEmpty(it.FileName, it.Name)
		if strings.ContainsAny(name, "?#\r\n") || strings.Contains(name, "://") || name == "" || len(name) > 512 {
			continue
		}
		size := it.SizeBytes
		if size == nil {
			size = it.Size
		}
		if size != nil && *size < 0 {
			size = nil
		}
		mime := firstNonEmpty(it.ContentType, it.MIMEType)
		if len(mime) > 128 || strings.ContainsAny(mime, "?=; \r\n") || strings.Count(mime, "/") != 1 {
			mime = ""
		}
		out = append(out, platform.ReportAttachment{Name: path.Base(strings.ReplaceAll(name, "\\", "/")), ContentType: mime, Bytes: size})
		if len(out) == 100 {
			break
		}
	}
	return out
}

// Some pages draw the arrow as SVG between two status pills.
func feedBadgeStates(n *html.Node) (string, string) {
	var labels []string
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		if c.Type != html.ElementNode || c.Data == "svg" {
			continue
		}
		if _, s := feedBadgeStatesText(collapseSpaces(inlineText(c))); s != "" {
			labels = append(labels, s)
		}
	}
	if len(labels) == 2 {
		return labels[0], labels[1]
	}
	if len(labels) == 1 {
		return "", labels[0]
	}
	return feedBadgeStatesText(collapseSpaces(inlineText(n)))
}
func feedBadgeStatesText(s string) (string, string) {
	l := strings.ToLower(strings.TrimSpace(s))
	for _, pre := range []string{"report status changed to ", "status changed to ", "status: ", "report was ", "report ", "changed status to "} {
		if strings.HasPrefix(l, pre) {
			s = strings.TrimSpace(s[len(pre):])
			break
		}
	}
	switch strings.ToLower(s) {
	case "submitted", "new", "in review", "in analysis", "analysis", "in progress", "in triage", "under analysis", "under review", "triage", "analyzing", "analysing", "being analyzed", "being analysed", "triaging", "triaged", "reopened", "accepted", "validated", "declined", "rejected", "duplicate", "pending", "closed", "resolved", "fixed", "needs more info", "info requested", "out of scope", "informative", "spam":
		return "", s
	}
	return "", ""
}
