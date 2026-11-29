package store

import (
	"math"
	"testing"
)

// A yen bounty is not a dollar bounty: the queue compares programs across
// currencies, so the amount is converted before it is scored.
func TestToUSD(t *testing.T) {
	cases := []struct {
		amount   float64
		currency string
		want     float64
	}{
		{1000, "USD", 1000},
		{1000, "usd", 1000},
		{1000, " EUR ", 1080},
		{500000, "JPY", 3200},
		{10000, "CNY", 1400},
		{1000, "CHF", 1120},
		{0, "USD", 0},
		{-5, "EUR", 0},
		{1000, "", 0},
		{1000, "XYZ", 0},
	}
	for _, c := range cases {
		got := ToUSD(c.amount, c.currency)
		if diff := got - c.want; diff > 0.001 || diff < -0.001 {
			t.Errorf("ToUSD(%v, %q) = %v, want %v", c.amount, c.currency, got, c.want)
		}
	}
}

func TestUSDValueReportsUnknownUnits(t *testing.T) {
	for _, currency := range []string{"", "XYZ", "POINTS"} {
		if value, known := USDValue(500000, currency); value != 0 || known {
			t.Errorf("%q fabricated USD: %v %t", currency, value, known)
		}
	}
	if value, known := USDValue(0, "USD"); value != 0 || !known {
		t.Fatal("known zero must remain known")
	}
}

func TestUSDValueRejectsInvalidAmounts(t *testing.T) {
	for _, amount := range []float64{-1, math.NaN(), math.Inf(1), math.Inf(-1), math.MaxFloat64} {
		if value, known := USDValue(amount, "EUR"); known || value != 0 {
			t.Errorf("invalid amount became usable: %v %v", value, known)
		}
	}
}
