package web

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/store"
)

// The platform's severity counts include unpaid resolutions. Exercise observed
// awards separately, including a report visible in two feeds and a hidden one.
func TestProgramPayoutEvidence(t *testing.T) {
	e := newTestEnv(t)
	ctx := t.Context()
	p, err := e.store.Program(ctx, "fake", "acme")
	if err != nil {
		t.Fatal(err)
	}
	awarded := time.Date(2026, 7, 6, 0, 0, 0, 0, time.UTC)
	if err := e.store.Write(ctx, func(tx *store.Tx) error {
		for _, r := range []platform.Resolution{
			{ID: "101", ActivityAt: awarded, Action: "bounty", Bounty: ptrTo(1337.0)},
			{ID: "103", ActivityAt: awarded.Add(12 * time.Hour), Action: "bounty"},
			{ID: "104", ActivityAt: awarded.Add(18 * time.Hour), Action: "resolved", Bounty: ptrTo(725.0)},
		} {
			if _, err := tx.SaveResolution(ctx, p.ID, r); err != nil {
				return err
			}
		}
		_, err := tx.SaveDisclosure(ctx, p.ID, platform.Disclosure{ID: "105", Severity: "high", Bounty: ptrTo(263.0), DisclosedAt: awarded.Add(48 * time.Hour)})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	type summary struct {
		Handle     string
		Confidence string     `json:"payout_confidence"`
		Source     *string    `json:"paid_source"`
		Last       *time.Time `json:"last_paid_at"`
	}
	type severity struct {
		Severity string
		Paid     int      `json:"paid_reports"`
		Shown    int      `json:"amounts_shown"`
		Average  *float64 `json:"average_bounty"`
		Max      *float64 `json:"max_bounty"`
	}
	type detail struct {
		summary
		Evidence struct {
			Reports int `json:"observed_paid_reports"`
			Shown   int `json:"amounts_shown"`
			Paid90  struct {
				Value    *float64
				Source   *string
				Currency string
			} `json:"paid_90d"`
			Advertised *struct {
				Max  *float64
				From string
			}
			BySeverity []severity `json:"by_severity"`
		} `json:"payout_evidence"`
	}
	check := func(row summary) {
		t.Helper()
		switch row.Handle {
		case "acme":
			if row.Confidence != "high" || row.Source == nil || *row.Source != "actual" || row.Last == nil || !row.Last.Equal(awarded.Add(12*time.Hour)) {
				t.Errorf("actual or last award: %+v", row)
			}
		case "evil":
			if row.Confidence != "none" || row.Source == nil || *row.Source != "table" || row.Last != nil {
				t.Errorf("advertised only: %+v", row)
			}
		default:
			t.Errorf("unexpected program: %s", row.Handle)
		}
	}
	for _, version := range []string{"v1", "v2"} {
		path := "/api/" + version + "/programs"
		res, body := e.do(e.client(), http.MethodGet, path, nil, nil)
		var page struct{ Programs []summary }
		if res.StatusCode != 200 || json.Unmarshal([]byte(body), &page) != nil || len(page.Programs) != 2 {
			t.Fatalf("%s list: %d %.240s", version, res.StatusCode, body)
		}
		for _, item := range page.Programs {
			check(item)
		}
		for _, handle := range []string{"acme", "evil"} {
			res, body = e.do(e.client(), http.MethodGet, path+"/fake/"+handle+"?parts=facts,brief,rules", nil, nil)
			var d detail
			if res.StatusCode != 200 || json.Unmarshal([]byte(body), &d) != nil {
				t.Fatalf("%s detail: %d %.240s", version, res.StatusCode, body)
			}
			check(d.summary)
			v := d.Evidence
			if v.Advertised == nil || v.Advertised.Max == nil || v.Advertised.From != "table" {
				t.Errorf("listing missing: %+v", v)
				continue
			}
			if handle == "evil" {
				if len(v.BySeverity) != 0 || v.BySeverity == nil || v.Reports != 0 || v.Paid90.Value != nil || v.Paid90.Source != nil || *v.Advertised.Max != 100 {
					t.Errorf("table leaked into history: %+v", v)
				}
				continue
			}
			if *v.Advertised.Max != 15000 || v.Reports != 4 || v.Shown != 3 || len(v.BySeverity) != 2 || v.Paid90.Source == nil || *v.Paid90.Source != "actual" || v.Paid90.Value == nil || *v.Paid90.Value != 41500 || v.Paid90.Currency != "USD" {
				t.Errorf("evidence: %+v", v)
				continue
			}
			for _, s := range v.BySeverity {
				switch s.Severity {
				case "high":
					if s.Paid != 2 || s.Shown != 2 || s.Average == nil || *s.Average != 800 || s.Max == nil || *s.Max != 1337 {
						t.Errorf("high: %+v", s)
					}
				case "unknown":
					if s.Paid != 2 || s.Shown != 1 || s.Average == nil || *s.Average != 725 {
						t.Errorf("hidden: %+v", s)
					}
				default:
					t.Errorf("imported unpaid severity: %+v", s)
				}
			}
		}
	}
}

func TestPayoutSources(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	fresh, old, future := now.Add(-time.Hour), now.Add(-8*24*time.Hour), now.Add(time.Hour)
	amount, zero := 725.0, 0.0
	for _, test := range []struct {
		name                              string
		p                                 store.ProgramListItem
		paid                              store.ProgramPayments
		confidence, source, window, stats string
	}{
		{"no evidence", store.ProgramListItem{}, store.ProgramPayments{}, "none", "", "", "missing"},
		{"listed maximum", store.ProgramListItem{BountyMax: &amount, BountyFrom: store.PayFromListing}, store.ProgramPayments{}, "none", "table", "", "missing"},
		{"zero is a measurement", store.ProgramListItem{Paid90d: &zero, StatsCurrency: "USD", StatsCapturedAt: &fresh}, store.ProgramPayments{}, "none", "", "actual", "current"},
		{"rewarded count alone", store.ProgramListItem{Rewarded: ptrTo(2)}, store.ProgramPayments{}, "medium", "actual", "", "missing"},
		{"published average only", store.ProgramListItem{AvgPayout: &amount}, store.ProgramPayments{}, "medium", "actual", "", "missing"},
		{"private amounts", store.ProgramListItem{}, store.ProgramPayments{PaidReports: 2}, "medium", "actual", "", "missing"},
		{"estimated from accepted", store.ProgramListItem{Paid90d: &amount, Paid90dEstimated: true, StatsCurrency: "EUR", StatsCapturedAt: &fresh}, store.ProgramPayments{}, "medium", "estimated", "estimated", "current"},
		{"extrapolated window", store.ProgramListItem{Paid90d: &amount, CountedDays: ptrTo(45), StatsCurrency: "USD", StatsCapturedAt: &fresh}, store.ProgramPayments{}, "medium", "estimated", "estimated", "current"},
		{"rewarded times average", store.ProgramListItem{ProgramRef: store.ProgramRef{Platform: "bugcrowd"}, Paid90d: &amount, CountedDays: ptrTo(90), StatsCurrency: "USD", StatsCapturedAt: &fresh}, store.ProgramPayments{}, "medium", "estimated", "estimated", "current"},
		{"lifetime and estimated window", store.ProgramListItem{PaidAll: &amount, Paid90d: &amount, Paid90dEstimated: true, StatsCurrency: "EUR", StatsCapturedAt: &fresh}, store.ProgramPayments{}, "medium", "actual", "estimated", "current"},
		{"unknown unit", store.ProgramListItem{Paid90d: &amount, StatsCurrency: "ZZZ", StatsCapturedAt: &fresh}, store.ProgramPayments{}, "medium", "actual", "actual", "current"},
		{"stale stats", store.ProgramListItem{Paid90d: &amount, StatsCurrency: "EUR", StatsCapturedAt: &old}, store.ProgramPayments{}, "medium", "actual", "actual", "stale"},
		{"future stats", store.ProgramListItem{Paid90d: &amount, StatsCurrency: "USD", StatsCapturedAt: &future}, store.ProgramPayments{}, "medium", "actual", "actual", "missing"},
		{"complete counter", store.ProgramListItem{Paid90d: &amount, CountedDays: ptrTo(90), StatsCurrency: "EUR", StatsCapturedAt: &fresh}, store.ProgramPayments{}, "high", "actual", "actual", "current"},
	} {
		t.Run(test.name, func(t *testing.T) {
			summary := payoutSummary(test.p, test.paid, now)
			e := payoutEvidence(test.p, test.paid, now)
			read := func(s *string) string {
				if s == nil {
					return ""
				}
				return *s
			}
			if summary.PayoutConfidence != test.confidence || read(summary.PaidSource) != test.source || read(e.Paid90d.Source) != test.window || e.StatsStatus != test.stats || e.Paid90d.Currency != test.p.StatsCurrency {
				t.Fatalf("confidence %s source %q window %q stats %s", summary.PayoutConfidence, read(summary.PaidSource), read(e.Paid90d.Source), e.StatsStatus)
			}
			if (e.Paid90d.Method == "") != (test.p.Paid90d == nil) {
				t.Fatal("wrong method availability")
			}
			if test.p.Paid90dEstimated && e.Paid90d.Method != "accepted_times_average" {
				t.Fatal("estimate missing source method")
			}
			if (e.Paid90d.Value == nil) != (test.p.Paid90d == nil) || (test.p.Paid90d != nil && *e.Paid90d.Value != *test.p.Paid90d) {
				t.Fatal("lost missing/zero distinction")
			}
		})
	}
}

func TestPayoutMCP(t *testing.T) {
	e := newTestEnv(t)
	const rpc = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"huntdeck_program","arguments":{"platform":"fake","handle":"acme"}}}`
	status, body := mcpRequest(t, e.client(), e.srv.URL+"/mcp/rpc", rpc, "", nil)
	var reply struct {
		Result struct {
			Content []struct{ Text string }
			IsError bool
		}
	}
	if status != 200 || json.Unmarshal([]byte(body), &reply) != nil || reply.Result.IsError || len(reply.Result.Content) != 1 {
		t.Fatalf("MCP: %d %.200s", status, body)
	}
	var d struct {
		Confidence string `json:"payout_confidence"`
		Source     string `json:"paid_source"`
		Evidence   struct {
			Paid int `json:"observed_paid_reports"`
		} `json:"payout_evidence"`
	}
	if json.Unmarshal([]byte(reply.Result.Content[0].Text), &d) != nil || d.Confidence != "high" || d.Source != "actual" || d.Evidence.Paid != 1 {
		t.Errorf("default projection: %+v", d)
	}
}

func TestRecordedAmountsAndScopeSnapshot(t *testing.T) {
	e := newTestEnv(t)
	for _, v := range []struct {
		n    *float64
		want string
	}{{nil, "unknown"}, {ptrTo(0.0), "zero"}, {ptrTo(0.5), "positive"}} {
		if a := payoutAmount(v.n, "EUR", false, "published"); a.Observation != v.want || (a.Value == nil) != (v.n == nil) {
			t.Fatalf("amount observation %+v", a)
		}
	}
	p, err := e.store.Program(t.Context(), "fake", "acme")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.store.Write(t.Context(), func(tx *store.Tx) error { return tx.MarkScopeFailed(t.Context(), p.ID) }); err != nil {
		t.Fatal(err)
	}
	for _, route := range []string{"/api/v1/programs/fake/acme", "/api/v2/programs/fake/acme"} {
		res, body := e.do(e.client(), "GET", route, nil, nil)
		var metadata struct {
			Status string     `json:"scope_snapshot"`
			At     *time.Time `json:"scope_failed_at"`
		}
		if res.StatusCode != 200 || json.Unmarshal([]byte(body), &metadata) != nil || metadata.Status != "sync_failed" || metadata.At == nil {
			t.Fatalf("missing failure evidence %s", route)
		}
	}
}
