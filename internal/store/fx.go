package store

import (
	"context"
	"strings"
	"time"
)

// Exchange rates (fx_rates): units of a currency per euro on a working
// day, from the European Central Bank. Earnings are shown in US dollars,
// each payment at its award day's rate.

// FXRate is one currency's rate on one day.
type FXRate struct {
	Currency string
	Day      string // YYYY-MM-DD
	PerEUR   float64
}

// fxRateAt is the SQL for a currency's per-euro rate on a payment's award
// day: the latest on or before it, from at most two weeks before (a gap
// in the rates, not an old rate, leaves it unconverted). The euro's own is 1.
func fxRateAt(cur string) string {
	return `(CASE WHEN ` + cur + ` = 'EUR' THEN 1.0 ELSE (SELECT x.per_eur FROM fx_rates x WHERE x.currency = ` + cur + `
		AND x.day <= substr(y.awarded_at, 1, 10) AND x.day >= date(substr(y.awarded_at, 1, 10), '-14 days')
		ORDER BY x.day DESC LIMIT 1) END)`
}

// paymentUSD is the SQL for payment y's amount in US dollars, or NULL
// without the rates for it.
var paymentUSD = `(CASE WHEN y.currency = 'USD' THEN y.amount ELSE y.amount * ` + fxRateAt("'USD'") + ` / ` + fxRateAt("y.currency") + ` END)`

// SaveFXRates stores rates, replacing a day's that were there.
func (s *Store) SaveFXRates(ctx context.Context, rates []FXRate) error {
	if len(rates) == 0 {
		return nil
	}
	return s.Write(ctx, func(tx *Tx) error {
		for _, r := range rates {
			if r.PerEUR <= 0 || len(r.Day) != len(time.DateOnly) || len(r.Currency) != 3 {
				continue
			}
			if _, err := tx.tx.ExecContext(ctx, `INSERT INTO fx_rates (currency, day, per_eur) VALUES (?, ?, ?)
				ON CONFLICT (currency, day) DO UPDATE SET per_eur = excluded.per_eur`, strings.ToUpper(r.Currency), r.Day, r.PerEUR); err != nil {
				return err
			}
		}
		return nil
	})
}

// FXNeed is what converting the earnings needs: the currencies paid in
// other than US dollars (USD's own rate is needed for them too), and the
// earliest day one was awarded. Empty when every payment is in dollars,
// so nothing is fetched.
type FXNeed struct {
	Currencies []string
	Since      string // YYYY-MM-DD
}

// FXNeeded reports the rates the payments need.
func (s *Store) FXNeeded(ctx context.Context) (FXNeed, error) {
	var need FXNeed
	rows, err := s.db.R.QueryContext(ctx, `SELECT currency, MIN(substr(awarded_at, 1, 10)) FROM my_report_payments
		WHERE currency <> 'USD' GROUP BY currency ORDER BY currency`)
	if err != nil {
		return need, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var cur, since string
		if err := rows.Scan(&cur, &since); err != nil {
			return need, err
		}
		need.Currencies = append(need.Currencies, cur)
		if need.Since == "" || since < need.Since {
			need.Since = since
		}
	}
	return need, rows.Err()
}

// FXSpan is the first and last day with a US dollar rate stored ("" with
// none).
func (s *Store) FXSpan(ctx context.Context) (first, last string, err error) {
	err = s.db.R.QueryRowContext(ctx, `SELECT COALESCE(MIN(day), ''), COALESCE(MAX(day), '') FROM fx_rates WHERE currency = 'USD'`).Scan(&first, &last)
	return first, last, err
}

// FXFirstDays is each currency's first day with a rate stored.
func (s *Store) FXFirstDays(ctx context.Context) (map[string]string, error) {
	rows, err := s.db.R.QueryContext(ctx, `SELECT currency, MIN(day) FROM fx_rates GROUP BY currency`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[string]string{}
	for rows.Next() {
		var c, d string
		if err := rows.Scan(&c, &d); err != nil {
			return nil, err
		}
		out[c] = d
	}
	return out, rows.Err()
}
