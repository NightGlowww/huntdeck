package hackerone

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/httpclient"
	"github.com/mdpsec/huntdeck/internal/platform"
)

// timelineServer answers report timeline queries from reports (report ID to
// its activities as JSON); others are "Report does not exist". A non-zero
// status fails every request with it.
func timelineServer(t *testing.T, reports map[int64]string, status int) (*Client, *[]int) {
	t.Helper()
	var sizes []int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Error("timeline request sent credentials")
		}
		if status != 0 {
			w.WriteHeader(status)
			return
		}
		var req struct {
			Query     string           `json:"query"`
			Variables map[string]int64 `json:"variables"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatal(err)
		}
		sizes = append(sizes, len(req.Variables))
		data := map[string]json.RawMessage{}
		var errs []map[string]any
		for k, id := range req.Variables {
			alias := "t" + strings.TrimPrefix(k, "r")
			if !strings.Contains(req.Query, alias+": report(id: $"+k+")") || !strings.Contains(req.Query, "$"+k+": Int!") {
				t.Fatalf("query lacks %s: %s", alias, req.Query)
			}
			if a, ok := reports[id]; ok {
				data[alias] = json.RawMessage(`{"activities":{"edges":` + a + `}}`)
			} else {
				data[alias] = json.RawMessage("null")
				errs = append(errs, map[string]any{"message": "Report does not exist", "path": []string{alias}, "type": "NOT_FOUND"})
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": data, "errors": errs})
	}))
	t.Cleanup(srv.Close)
	c, err := New(Options{
		Username: "user", Token: "token", GraphQLURL: srv.URL, StatsPerSecond: 1e6,
		HTTP: httpclient.New(httpclient.Options{RatePerSecond: 1000, Burst: 100, MaxAttempts: 2,
			Sleep: func(context.Context, time.Duration) error { return nil }}),
	})
	if err != nil {
		t.Fatal(err)
	}
	return c, &sizes
}

func node(typ, at string) string {
	if at == "" {
		return fmt.Sprintf(`{"node":{"__typename":%q}}`, typ)
	}
	return fmt.Sprintf(`{"node":{"__typename":%q,"created_at":%q}}`, typ, at)
}

func TestFetchTimelines(t *testing.T) {
	reports := map[int64]string{
		// Paid at triage (and a bonus), resolved later.
		101: "[" + strings.Join([]string{node("ActivitiesBugFiled", ""), node("ActivitiesComment", ""),
			node("ActivitiesBountyAwarded", "2023-08-23T20:38:07Z"), node("ActivitiesBountyAwarded", "2023-08-23T09:14:45Z"),
			node("ActivitiesBugResolved", "2024-02-25T09:26:43Z"), node("ActivitiesReportBecamePublic", "")}, ",") + "]",
		// Resolved, never paid.
		102: "[" + node("ActivitiesBugResolved", "2025-01-02T00:00:00Z") + "]",
		// A timeline the program keeps to itself.
		103: "[]",
	}
	c, sizes := timelineServer(t, reports, 0)
	got, err := c.FetchTimelines(context.Background(), []string{"101", "999", "102", "103", "not-an-id"})
	if err != nil {
		t.Fatal(err)
	}
	at := func(s string) *time.Time { v, _ := time.Parse(time.RFC3339, s); return &v }
	want := []platform.Timeline{
		{ID: "101", Found: true, ResolvedAt: at("2024-02-25T09:26:43Z"), BountyAt: at("2023-08-23T09:14:45Z"), Bounties: 2},
		{ID: "999"},
		{ID: "102", Found: true, ResolvedAt: at("2025-01-02T00:00:00Z")},
		{ID: "103", Found: true},
		{ID: "not-an-id"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d timelines, want %d: %+v", len(got), len(want), got)
	}
	for i, w := range want {
		g := got[i]
		if g.ID != w.ID || g.Found != w.Found || g.Bounties != w.Bounties || !sameTime(g.ResolvedAt, w.ResolvedAt) || !sameTime(g.BountyAt, w.BountyAt) {
			t.Errorf("timeline %d = %+v, want %+v", i, g, w)
		}
	}
	// Three reports per request; the bad ID isn't asked for.
	if fmt.Sprint(*sizes) != "[3 1]" {
		t.Errorf("request sizes %v, want [3 1]", *sizes)
	}
}

func TestFetchTimelinesFails(t *testing.T) {
	for _, status := range []int{http.StatusInternalServerError, http.StatusTooManyRequests} {
		c, _ := timelineServer(t, nil, status)
		got, err := c.FetchTimelines(context.Background(), []string{"1", "2", "3", "4"})
		if err == nil || len(got) != 0 {
			t.Errorf("HTTP %d: got %+v, %v; want an error and nothing", status, got, err)
		}
	}
}

func sameTime(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Equal(*b)
}
