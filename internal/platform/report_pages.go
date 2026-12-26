package platform

import (
	"errors"
	"strings"
)

// ReportPages counts a single listing. Start a new one for each independent
// tab or feed: a report may legitimately appear in both.
type ReportPages struct {
	seen                     map[string]struct{}
	rows, page, total, pages int
}

// ReportPageInfo holds the pagination signals actually supplied by a feed.
// PerPage is a fallback only when neither totals nor page counts are known.
type ReportPageInfo struct {
	Total, Pages, PerPage int
	Next                  bool
}

// CheckReportPage returns whether another page is needed. An absent array,
// an early end or a repeated ID cannot establish that a saved report is gone.
// Errors deliberately omit report IDs and cursor URLs.
func CheckReportPage[T any](p *ReportPages, batch []T, key func(T) string, info ReportPageInfo) (bool, error) {
	if batch == nil {
		return false, errors.New("missing collection in report response")
	}
	p.page++
	p.total = max(p.total, info.Total)
	p.pages = max(p.pages, info.Pages)
	if len(batch) == 0 {
		if info.Next || p.rows < p.total || p.page < p.pages || (p.page > 1 && p.page <= p.pages) {
			return false, errors.New("report listing ended before all pages were read")
		}
		return false, nil
	}
	if key != nil {
		if p.seen == nil {
			p.seen = make(map[string]struct{})
		}
		for _, v := range batch {
			id := strings.TrimSpace(key(v))
			if id == "" {
				return false, errors.New("missing report identifier")
			}
			if _, duplicate := p.seen[id]; duplicate {
				return false, errors.New("report listing repeated an identifier")
			}
			p.seen[id] = struct{}{}
		}
	}
	p.rows += len(batch)
	if info.Next || p.page < p.pages {
		return true, nil
	}
	if p.total > 0 {
		if p.rows > p.total || (p.pages > 0 && p.rows < p.total) {
			return false, errors.New("report count disagrees with pagination")
		}
		return p.rows < p.total, nil
	}
	return p.pages == 0 && info.PerPage > 0 && len(batch) >= info.PerPage, nil
}
