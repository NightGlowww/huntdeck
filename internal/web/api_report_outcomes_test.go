package web

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
)

// Use submission months, including an empty month and a month with only
// pending reports. Accepted is already a decision even before resolution.
func TestMonthlyReportOutcomes(t *testing.T) {
	e := newTestEnv(t)
	first := time.Date(2025, 1, 12, 12, 0, 0, 0, time.UTC)
	var reports []platform.Report
	for i, v := range []struct {
		month int
		state string
	}{
		{0, platform.ReportDuplicate}, {0, platform.ReportAccepted}, {0, platform.ReportNew}, {0, platform.ReportTriaged},
		{1, platform.ReportNew}, {3, platform.ReportResolved},
	} {
		reports = append(reports, platform.Report{Key: string(rune('A' + i)), ProgramHandle: "acme", State: v.state, SubmittedAt: first.AddDate(0, v.month, 0)})
	}
	if _, err := e.store.SaveReports(t.Context(), "fake", reports); err != nil {
		t.Fatal(err)
	}
	check := func(body string) {
		t.Helper()
		var response struct {
			Decided int
			Months  []struct {
				Month      string
				Decided    *int
				Duplicates int
				Rate       *float64 `json:"duplicate_rate"`
			}
		}
		if json.Unmarshal([]byte(body), &response) != nil || response.Decided != 3 || len(response.Months) != 4 {
			t.Fatalf("analytics: %.350s", body)
		}
		for i, w := range []struct {
			decided int
			rate    *float64
		}{{2, ptrTo(0.5)}, {0, nil}, {0, nil}, {1, ptrTo(0.0)}} {
			m := response.Months[i]
			if m.Duplicates != []int{1, 0, 0, 0}[i] || m.Month != first.AddDate(0, i, 0).Format("2006-01") || m.Decided == nil || *m.Decided != w.decided || (m.Rate == nil) != (w.rate == nil) || (m.Rate != nil && *m.Rate != *w.rate) {
				t.Errorf("month %d outcomes %+v", i, m)
			}
		}
	}
	res, body := e.do(e.client(), http.MethodGet, "/api/v1/reports/analytics?from=2025-01&to=2025-04", nil, nil)
	if res.StatusCode != 200 {
		t.Fatal(res.StatusCode)
	}
	check(body)
	const rpc = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"huntdeck_reports_analytics","arguments":{"from":"2025-01","to":"2025-04"}}}`
	status, body := mcpRequest(t, e.client(), e.srv.URL+"/mcp/rpc", rpc, "", nil)
	var reply struct {
		Result struct {
			Content []struct{ Text string }
			IsError bool
		}
	}
	if status != 200 || json.Unmarshal([]byte(body), &reply) != nil || reply.Result.IsError || len(reply.Result.Content) != 1 {
		t.Fatalf("MCP analytics: %d", status)
	}
	check(reply.Result.Content[0].Text)
}
