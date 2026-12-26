package hackerone

import (
	"net/http"
	"testing"
)

func TestIncompleteReportPages(t *testing.T) {
	f := newFakeAPI(t)
	f.reportRoutes()
	f.override["/hackers/me/reports"] = func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"links":{}}`)) }
	_, complete, err := fetchAll(t, f.client(t, "user", "token"), nil, 0)
	if complete || err == nil {
		t.Errorf("malformed or truncated report listing returned complete=%v err=%v", complete, err)
	}
}

func TestUndatedReportDoesNotConfirmRemoval(t *testing.T) {
	f := newFakeAPI(t)
	f.reportRoutes()
	f.override["/hackers/me/reports"] = func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"data":[{"id":"sample-report","attributes":{"state":"new"}}],"links":{}}`))
	}
	_, complete, err := fetchAll(t, f.client(t, "user", "token"), nil, 0)
	if complete || err == nil {
		t.Fatal("an undecodable listing was treated as proof of removal")
	}
}
