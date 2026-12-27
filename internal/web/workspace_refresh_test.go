package web

import (
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/store"
)

// Display preferences do not use platform status. The polling editor
// does need fresh evidence, including on a second visit to the same URL.
func TestSettingsReadBoundaries(t *testing.T) {
	var checks, reports atomic.Int32
	e := newTestEnv(t, func(d *Deps) {
		d.Platforms[0].Credentials = func() []platform.Credential {
			checks.Add(1)
			return nil
		}
		d.Platforms[0].Reports = func() bool {
			reports.Add(1)
			return true
		}
	})
	c := e.client()
	for _, tab := range []string{"display", "you", "reports"} {
		if res, _ := e.do(c, http.MethodGet, "/settings?tab="+tab, nil, nil); res.StatusCode != http.StatusOK {
			t.Fatalf("%s: HTTP %d", tab, res.StatusCode)
		}
	}
	if checks.Load() != 0 || reports.Load() != 0 {
		t.Errorf("preferences requested %d credential and %d report checks", checks.Load(), reports.Load())
	}
	_, before := e.do(c, http.MethodGet, "/settings", nil, nil)
	e.addReports(t)
	_, after := e.do(c, http.MethodGet, "/settings", nil, nil)
	const link = `href="/reports?platform=fake">2 reports`
	if strings.Contains(before, link) || !strings.Contains(after, link) || checks.Load() == 0 || reports.Load() == 0 {
		t.Error("schedule did not reflect the newly stored reports or omitted connection evidence")
	}
}

// Whichever page ran first, the next committed poll must change both
// the global update time and the board's platform entry.
func TestWorkspaceRefreshAfterPoll(t *testing.T) {
	e := newTestEnv(t)
	c := e.client()
	_, before := e.do(c, http.MethodGet, "/", nil, nil)
	stamp := e.store.Now().Add(time.Minute).Truncate(time.Second)
	other := store.New(e.db, func() time.Time { return stamp })
	id, err := other.StartRun(t.Context(), "fake", "quick", "scheduled", 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := other.FinishRun(t.Context(), store.Run{ID: id, Status: store.RunOK}); err != nil {
		t.Fatal(err)
	}
	want := `data-at="` + stamp.Format(time.RFC3339) + `"`
	if strings.Contains(before, want) {
		t.Fatal("fixture does not distinguish the two poll times")
	}
	_, body := e.do(c, http.MethodGet, "/", nil, nil)
	doc := parseContractHTML(t, body)
	for _, name := range []string{"updated", "board-status"} {
		n := firstClassNode(doc, name)
		if n == nil {
			t.Fatalf("missing %s", name)
		}
		found := false
		for _, span := range contractElements(n, "span", "") {
			if attrVal(span, "data-at") == stamp.Format(time.RFC3339) {
				found = true
			}
		}
		if !found {
			t.Errorf("%s did not show the committed poll timestamp", name)
		}
	}
}
