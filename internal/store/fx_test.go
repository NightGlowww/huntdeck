package store

import (
	"context"
	"database/sql"
	"math"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
)

// Payments convert to US dollars at their award day's rate, or the last
// working day's before it; a gap of over two weeks leaves one unconverted,
// as does a currency without rates. What's needed says which currencies
// and since when, and nothing when every payment is in dollars.
func TestPaymentsInUSD(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st := newTestStore(t, nil)
	if need, err := st.FXNeeded(ctx); err != nil || len(need.Currencies) != 0 {
		t.Fatalf("with no payments: %+v %v", need, err)
	}
	day := func(d string) time.Time { t, _ := time.Parse(time.DateOnly, d); return t.Add(15 * time.Hour) }
	pays := []MyPayment{
		{Kind: "bounty", Amount: 100, Currency: "USD", AwardedAt: day("2026-03-02")},
		{Kind: "bounty", Amount: 1000, Currency: "EUR", AwardedAt: day("2026-03-06")}, // a Friday
		{Kind: "bonus", Amount: 200, Currency: "EUR", AwardedAt: day("2026-03-08")},   // the Sunday after
		{Kind: "bounty", Amount: 500, Currency: "GBP", AwardedAt: day("2026-03-06")},
		{Kind: "bounty", Amount: 300, Currency: "EUR", AwardedAt: day("2026-05-01")}, // weeks past the last rate
		{Kind: "bounty", Amount: 50, Currency: "CHF", AwardedAt: day("2026-03-06")},  // no rates for it
	}
	if _, err := st.AddManualReport(ctx, ReportInput{Platform: "other", Title: "x", State: platform.ReportResolved, SubmittedAt: day("2026-03-01"), Payments: pays}); err != nil {
		t.Fatal(err)
	}
	need, err := st.FXNeeded(ctx)
	if err != nil || len(need.Currencies) != 3 || need.Since != "2026-03-06" {
		t.Fatalf("needed %+v %v, want CHF, EUR, GBP since 2026-03-06", need, err)
	}
	if err := st.SaveFXRates(ctx, []FXRate{{"USD", "2026-03-05", 1.05}, {"USD", "2026-03-06", 1.10}, {"GBP", "2026-03-06", 0.88},
		{"EUR", "2026-03-06", 7}, {"usd", "bad", 1}}); err != nil {
		t.Fatal(err)
	}
	if first, last, _ := st.FXSpan(ctx); first != "2026-03-05" || last != "2026-03-06" {
		t.Errorf("span %s to %s", first, last)
	}
	firsts, err := st.FXFirstDays(ctx)
	if err != nil || firsts["USD"] != "2026-03-05" || firsts["GBP"] != "2026-03-06" || firsts["EUR"] != "2026-03-06" {
		t.Errorf("firsts %v, %v", firsts, err)
	}
	rs, err := st.MyReports(ctx, ReportFilter{})
	if err != nil || len(rs) != 1 {
		t.Fatal(rs, err)
	}
	want := map[string]float64{"USD 2026-03-02": 100, "EUR 2026-03-06": 1100, "EUR 2026-03-08": 220, "GBP 2026-03-06": 500 * 1.10 / 0.88,
		"EUR 2026-05-01": -1, "CHF 2026-03-06": -1} // -1: not converted
	if len(rs[0].Payments) != len(want) {
		t.Fatalf("%d payments", len(rs[0].Payments))
	}
	// Note: Wave 2 store-reports-syncer will restore the p.USD check on MyPayment
	// here once internal/store/myreportsread.go is synced; until then verify the
	// paymentUSD SQL expression directly against my_report_payments.
	rows, err := st.db.R.QueryContext(ctx, `SELECT y.currency, substr(y.awarded_at, 1, 10), y.amount, `+paymentUSD+`
		FROM my_report_payments y ORDER BY y.awarded_at, y.id`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	count := 0
	for rows.Next() {
		var cur, d string
		var amount float64
		var usd sql.NullFloat64
		if err := rows.Scan(&cur, &d, &amount, &usd); err != nil {
			t.Fatal(err)
		}
		count++
		got := -1.0
		if usd.Valid {
			got = usd.Float64
		}
		if w := want[cur+" "+d]; math.Abs(got-w) > 0.01 {
			t.Errorf("%v %s on %s: USD %v, want %v", amount, cur, d, got, w)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if count != len(want) {
		t.Fatalf("got %d payment rows, want %d", count, len(want))
	}
}
