package reports

import (
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/store"
)

// Payments with a rate show in dollars with what was paid kept; those
// without stay as they are; the reports handed in aren't changed.
func TestInUSD(t *testing.T) {
	t.Parallel()
	usd := 1080.0
	at := time.Date(2026, 3, 6, 12, 0, 0, 0, time.UTC)
	in := []store.MyReport{{Payments: []store.MyPayment{
		{Amount: 1000, Currency: "EUR", AwardedAt: at, USD: &usd},
		{Amount: 50, Currency: "CHF", AwardedAt: at},
		{Amount: 200, Currency: "USD", AwardedAt: at, USD: func() *float64 { v := 200.0; return &v }()},
	}}, {}}
	out, converted := InUSD(in)
	if !converted || len(out) != 2 {
		t.Fatalf("converted %v, %d reports", converted, len(out))
	}
	p := out[0].Payments
	if p[0].Amount != 1080 || p[0].Currency != "USD" || p[0].OrigAmount != 1000 || p[0].OrigCurrency != "EUR" {
		t.Errorf("euros: %+v", p[0])
	}
	if p[1].Currency != "CHF" || p[1].OrigCurrency != "" || p[2].OrigCurrency != "" {
		t.Errorf("unconverted or already dollars: %+v %+v", p[1], p[2])
	}
	if in[0].Payments[0].Currency != "EUR" {
		t.Error("the reports handed in were changed")
	}
	if got := Earned(out, nil); len(got) != 2 || got[0].Currency != "USD" || got[0].Value != 1280 {
		t.Errorf("earned %v, want 1280 USD and the francs apart", got)
	}
	if _, converted := InUSD([]store.MyReport{{Payments: []store.MyPayment{{Amount: 5, Currency: "USD"}}}}); converted {
		t.Error("dollars alone count as converted")
	}
}
