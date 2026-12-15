package web

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/store"
)

// With exchange rates on, earnings in euros show in dollars at the award
// day's rate (the report page says what was paid), and the API keeps the
// euros with the dollars beside them; off, each currency stays apart.
func TestEarningsInUSD(t *testing.T) {
	t.Parallel()
	for _, on := range []bool{true, false} {
		t.Run(strconv.FormatBool(on), func(t *testing.T) {
			t.Parallel()
			e := newTestEnv(t, func(d *Deps) { d.ExchangeRates = on })
			ctx := context.Background()
			at := time.Date(2026, 3, 6, 12, 0, 0, 0, time.UTC)
			id, err := e.store.AddManualReport(ctx, store.ReportInput{Platform: "hackenproof", ProgramName: "Acme", Title: "SSRF",
				State: platform.ReportResolved, SubmittedAt: at.AddDate(0, 0, -10), Payments: []store.MyPayment{
					{Kind: "bounty", Amount: 1000, Currency: "EUR", AwardedAt: at}, {Kind: "bounty", Amount: 500, Currency: "USD", AwardedAt: at}}})
			if err != nil {
				t.Fatal(err)
			}
			if err := e.store.SaveFXRates(ctx, []store.FXRate{{Currency: "USD", Day: "2026-03-06", PerEUR: 1.08}}); err != nil {
				t.Fatal(err)
			}
			c := e.client()
			_, body := e.do(c, "GET", "/reports/analytics", nil, nil)
			if got := strings.Contains(body, "in US dollars at each payment"); got != on {
				t.Errorf("analytics says converted: %v", got)
			}
			if got := strings.Contains(body, "€1,000") || strings.Contains(body, "€1k"); got == on {
				t.Errorf("analytics shows euros apart: %v", got)
			}
			_, body = e.do(c, "GET", "/reports/"+strconv.FormatInt(id, 10), nil, nil)
			if got := strings.Contains(body, "at the award day") && strings.Contains(body, "(€1"); got != on {
				t.Errorf("report page shows the dollars with the euros paid: %v", got)
			}
			_, body = e.do(c, "GET", "/api/v1/reports?platform=hackenproof", nil, nil)
			var list struct {
				Reports []struct {
					Payments []struct {
						Amount    float64  `json:"amount"`
						Currency  string   `json:"currency"`
						AmountUSD *float64 `json:"amount_usd"`
					} `json:"payments"`
				} `json:"reports"`
			}
			if err := json.Unmarshal([]byte(body), &list); err != nil || len(list.Reports) != 1 {
				t.Fatalf("api: %v %s", err, body)
			}
			for _, p := range list.Reports[0].Payments {
				if p.Currency == "EUR" && (p.Amount != 1000 || (p.AmountUSD != nil) != on || (on && *p.AmountUSD != 1080)) {
					t.Errorf("api euros: %+v", p)
				}
			}
			_, body = e.do(c, "GET", "/api/v1/reports/"+strconv.FormatInt(id, 10), nil, nil)
			var detail struct {
				Payments []struct {
					Amount    float64  `json:"amount"`
					Currency  string   `json:"currency"`
					AmountUSD *float64 `json:"amount_usd"`
				} `json:"payments"`
			}
			if err := json.Unmarshal([]byte(body), &detail); err != nil {
				t.Fatalf("api detail: %v %s", err, body)
			}
			for _, p := range detail.Payments {
				if p.Currency == "EUR" && (p.Amount != 1000 || (p.AmountUSD != nil) != on || (on && *p.AmountUSD != 1080)) {
					t.Errorf("api detail euros: %+v", p)
				}
			}
		})
	}
}
