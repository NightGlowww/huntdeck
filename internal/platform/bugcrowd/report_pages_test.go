package bugcrowd

import (
	"net/http"
	"testing"
)

func TestIncompleteReportPages(t *testing.T) {
	f := newFake(t)
	f.extra = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/submissions.json" {
			return false
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"meta":{"totalHits":0}}`))
		return true
	}
	_, complete, err := fetchReports(t, f.client(t, Options{Session: goodSession}), nil, 0)
	if complete || err == nil {
		t.Errorf("malformed or truncated report listing returned complete=%v err=%v", complete, err)
	}
}
