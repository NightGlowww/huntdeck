package fx

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/mdpsec/huntdeck/internal/store"
)

// Store is what Updater needs of the database.
type Store interface {
	FXNeeded(ctx context.Context) (store.FXNeed, error)
	FXFirstDays(ctx context.Context) (map[string]string, error)
	FXSpan(ctx context.Context) (first, last string, err error)
	SaveFXRates(ctx context.Context, rates []store.FXRate) error
}

// Updater keeps the rates the earnings need: nothing while every payment
// is in US dollars; the history once, when a currency's rates don't reach
// back to its first payment; then the last 90 days when the newest stored
// is older than today.
type Updater struct {
	Client *Client
	Store  Store
	Now    func() time.Time

	mu          sync.Mutex
	unknown     map[string]bool // currencies the bank doesn't quote: not asked for again
	historyFrom string          // the history was read from this day on: not again for later days
}

// Result says what an update did.
type Result struct {
	Needed  int    // currencies converted
	Read    string // "", "history" or "recent"
	Saved   int    // rates stored
	Unknown []string
}

// Update reads the rates missing, if any.
func (u *Updater) Update(ctx context.Context) (Result, error) {
	var res Result
	need, err := u.Store.FXNeeded(ctx)
	if err != nil || len(need.Currencies) == 0 {
		return res, err
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	var want []string
	for _, c := range need.Currencies {
		if !u.unknown[c] {
			want = append(want, c)
		}
	}
	res.Needed = len(want)
	if len(want) == 0 {
		return res, nil
	}
	firsts, err := u.Store.FXFirstDays(ctx)
	if err != nil {
		return res, err
	}
	// The history is read from two weeks before the first payment (its
	// rate is the last working day's), when a currency's rates start after
	// that payment, and not again for the same span.
	since := day(need.Since).AddDate(0, 0, -14).Format(time.DateOnly)
	short := false
	for _, c := range append([]string{"USD"}, want...) {
		if c != "EUR" && (firsts[c] == "" || firsts[c] > need.Since) {
			short = true
		}
	}
	if u.historyFrom != "" && u.historyFrom <= since && !slices.ContainsFunc(want, func(c string) bool { return c != "EUR" && firsts[c] == "" }) {
		short = false // read already; the bank has nothing earlier
	}
	var rates []Rate
	switch _, last, err := u.Store.FXSpan(ctx); {
	case err != nil:
		return res, err
	case short:
		res.Read = "history"
		if rates, err = u.Client.History(ctx, want, since); err != nil {
			return res, err
		}
		u.historyFrom = since
		got := map[string]bool{}
		for _, r := range rates {
			got[r.Currency] = true
		}
		for _, c := range want {
			if c != "EUR" && !got[c] {
				if u.unknown == nil {
					u.unknown = map[string]bool{}
				}
				u.unknown[c] = true
				res.Unknown = append(res.Unknown, c)
			}
		}
	case last < u.now().UTC().Format(time.DateOnly):
		res.Read = "recent"
		if rates, err = u.Client.Recent(ctx, want); err != nil {
			return res, err
		}
	default:
		return res, nil
	}
	out := make([]store.FXRate, 0, len(rates))
	for _, r := range rates {
		out = append(out, store.FXRate{Currency: r.Currency, Day: r.Day, PerEUR: r.PerEUR})
	}
	if err := u.Store.SaveFXRates(ctx, out); err != nil {
		return res, fmt.Errorf("fx: save: %w", err)
	}
	res.Saved = len(out)
	slices.Sort(res.Unknown)
	return res, nil
}

func (u *Updater) now() time.Time {
	if u.Now != nil {
		return u.Now()
	}
	return time.Now()
}

func day(s string) time.Time {
	t, err := time.Parse(time.DateOnly, s)
	if err != nil {
		return time.Time{}
	}
	return t
}
