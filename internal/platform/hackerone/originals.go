package hackerone

// The report a duplicate duplicates. The Hacker API names it (the
// duplicate's activity-bug-duplicate has original_report_id) but won't
// show it: it isn't the hunter's (403). The website shows its author what
// the report page's "Duplicate of" box does, from GraphQL with the website
// session (verified live 2026-12-08): Report.duplicate_information, with
// the original's ID, severity rating and CVSS score, submission time and
// substate (and its title, which isn't kept). One query per duplicate whose
// details are read; none without the website login.

import (
	"context"
	"errors"
	"strconv"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/weblogin"
)

const originalQuery = `query($id: Int!) {
  me { id }
  report(id: $id) {
    duplicate_information { _id severity_rating severity_score submitted_at substate }
  }
}`

type duplicateInfoJSON struct {
	ID             string   `json:"_id"`
	SeverityRating *string  `json:"severity_rating"`
	SeverityScore  *float64 `json:"severity_score"`
	SubmittedAt    *string  `json:"submitted_at"`
	Substate       *string  `json:"substate"`
}

// addOriginal reads what the website shows about the report r duplicates.
// It says nothing (r.Original stays nil) when the report has no duplicate
// information.
func (c *Client) addOriginal(ctx context.Context, r *platform.Report) error {
	id, err := strconv.Atoi(r.Key)
	if err != nil {
		return nil
	}
	var data struct {
		Me     *struct{ ID string } `json:"me"`
		Report *struct {
			DuplicateInformation *duplicateInfoJSON `json:"duplicate_information"`
		} `json:"report"`
	}
	if err := c.webGraphQL(ctx, originalQuery, map[string]any{"id": id}, &data, func() bool { return data.Me != nil }); err != nil {
		return err
	}
	if data.Report == nil || data.Report.DuplicateInformation == nil {
		return nil
	}
	r.Original = convertOriginal(*data.Report.DuplicateInformation)
	if di := data.Report.DuplicateInformation; di.ID != "" {
		r.DuplicateOf = di.ID
	}
	return nil
}

func convertOriginal(di duplicateInfoJSON) *platform.ReportOriginal {
	o := &platform.ReportOriginal{SeverityFrom: platform.OriginalFromPlatform, CVSS: di.SeverityScore,
		SubmittedAt: parseTime(di.SubmittedAt)}
	switch rating := deref(di.SeverityRating); rating {
	case platform.SeverityNone, platform.SeverityLow, platform.SeverityMedium, platform.SeverityHigh, platform.SeverityCritical:
		o.Severity = rating
	}
	if st, ok := hackerOneStates[deref(di.Substate)]; ok {
		o.State = st
	}
	return o
}

// retryOriginal reports whether an original that couldn't be read is worth
// trying again next run: not when there's no website login, or HackerOne
// refused it.
func retryOriginal(err error) bool {
	return !errors.Is(err, platform.ErrNoWebLogin) && !weblogin.IsRejection(err)
}
