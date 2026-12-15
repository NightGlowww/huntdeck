package fx

import (
	"context"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/store"
)

type memStore struct {
	need  store.FXNeed
	rates map[string]map[string]float64 // currency → day → rate
}

func (m *memStore) FXNeeded(context.Context) (store.FXNeed, error) { return m.need, nil }
func (m *memStore) FXFirstDays(context.Context) (map[string]string, error) {
	out := map[string]string{}
	for c, days := range m.rates {
		for d := range days {
			if out[c] == "" || d < out[c] {
				out[c] = d
			}
		}
	}
	return out, nil
}
func (m *memStore) FXSpan(context.Context) (first, last string, err error) {
	for d := range m.rates["USD"] {
		if first == "" || d < first {
			first = d
		}
		if d > last {
			last = d
		}
	}
	return first, last, nil
}
func (m *memStore) SaveFXRates(_ context.Context, rs []store.FXRate) error {
	for _, r := range rs {
		if m.rates[r.Currency] == nil {
			m.rates[r.Currency] = map[string]float64{}
		}
		m.rates[r.Currency][r.Day] = r.PerEUR
	}
	return nil
}

func TestUpdater(t *testing.T) {
	t.Parallel()
	c, hits := server(t, 0, false)
	st := &memStore{rates: map[string]map[string]float64{}}
	now := time.Date(2026, 12, 4, 20, 0, 0, 0, time.UTC)
	u := &Updater{Client: c, Store: st, Now: func() time.Time { return now }}
	ctx := context.Background()
	step := func(name, wantRead string, wantHits int32) Result {
		t.Helper()
		res, err := u.Update(ctx)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if res.Read != wantRead || hits.Load() != wantHits {
			t.Fatalf("%s: read %q after %d requests, want %q after %d", name, res.Read, hits.Load(), wantRead, wantHits)
		}
		return res
	}
	step("every payment in dollars", "", 0)

	st.need = store.FXNeed{Currencies: []string{"EUR", "GBP"}, Since: "2026-12-04"}
	if res := step("first payments in euros and pounds", "history", 1); res.Saved != 4 {
		t.Errorf("saved %d, want USD and GBP for two days", res.Saved)
	}
	step("again the same day", "", 1)
	now = now.AddDate(0, 0, 2)
	step("two days on", "recent", 2)
	now = now.AddDate(0, 0, 1)

	// A currency the bank doesn't quote is read for once, then left.
	st.need = store.FXNeed{Currencies: []string{"EUR", "GBP", "XYZ"}, Since: "2026-12-03"}
	if res := step("a currency it doesn't quote", "history", 3); len(res.Unknown) != 1 || res.Unknown[0] != "XYZ" {
		t.Errorf("unknown %v", res.Unknown)
	}
	step("not asked for again", "recent", 4) // the newest rate is the fixture's, before today

	// A payment from before the bank's first rates: the history is read
	// for it once, not on every pass.
	st.need.Since = "1998-06-01"
	step("a payment older than the rates", "history", 5)
	step("its history read already", "recent", 6)
}
