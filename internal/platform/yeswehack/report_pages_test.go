package yeswehack

import (
	"testing"
)

func TestIncompleteReportPages(t *testing.T) {
	var c Client
	_, truncated, err := c.listReportPages(t.Context(), func(n int, p *reportListPageJSON) error {
		p.Pagination.NbPages = 2
		p.Items = []reportJSON{}
		if n == 1 {
			p.Items = append(p.Items, reportJSON{ID: "1"})
		}
		return nil
	})
	if !truncated && err == nil {
		t.Fatal("empty second page reported as a complete list")
	}
}
