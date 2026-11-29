package store

import (
	"math"
	"strings"
)

// USDValue uses the existing fixed approximation table, never a network feed.
// The boolean is evidence that the unit and amount are usable: an unknown or
// missing currency must not silently turn a face-value amount into dollars.
func USDValue(amount float64, currency string) (float64, bool) {
	if math.IsNaN(amount) || math.IsInf(amount, 0) || amount < 0 {
		return 0, false
	}
	var rate float64
	switch strings.ToUpper(strings.TrimSpace(currency)) {
	case "USD":
		rate = 1
	case "EUR":
		rate = 1.08
	case "GBP":
		rate = 1.27
	case "CAD":
		rate = 0.73
	case "AUD":
		rate = 0.66
	case "NZD":
		rate = 0.60
	case "CHF":
		rate = 1.12
	case "SEK":
		rate = 0.095
	case "NOK":
		rate = 0.094
	case "DKK":
		rate = 0.145
	case "PLN":
		rate = 0.25
	case "CZK":
		rate = 0.043
	case "HUF":
		rate = 0.0028
	case "RON":
		rate = 0.22
	case "INR":
		rate = 0.012
	case "JPY":
		rate = 0.0064
	case "CNY":
		rate = 0.14
	case "KRW":
		rate = 0.00073
	case "SGD":
		rate = 0.74
	case "HKD":
		rate = 0.128
	case "BRL":
		rate = 0.20
	case "MXN":
		rate = 0.05
	case "ZAR":
		rate = 0.055
	case "ILS":
		rate = 0.27
	case "TRY":
		rate = 0.029
	case "UAH":
		rate = 0.024
	default:
		return 0, false
	}
	value := amount * rate
	if math.IsNaN(value) || math.IsInf(value, 0) {
		return 0, false
	}
	return value, true
}

// ToUSD is the compatibility wrapper. Unknown units return no dollar amount.
func ToUSD(amount float64, currency string) float64 {
	value, _ := USDValue(amount, currency)
	return value
}
