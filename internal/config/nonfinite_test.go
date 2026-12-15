package config

import (
	"math"
	"testing"
)

func TestRequestRatesMustBeFinite(t *testing.T) {
	cases := []struct {
		name string
		rate func(Config) float64
	}{
		{"H1_RATE", func(c Config) float64 { return c.HackerOne.RatePerSecond }},
		{"BC_RATE", func(c Config) float64 { return c.Bugcrowd.RatePerSecond }},
		{"IT_RATE", func(c Config) float64 { return c.Intigriti.RatePerSecond }},
		{"YWH_RATE", func(c Config) float64 { return c.YesWeHack.RatePerSecond }},
		{"VB_RATE", func(c Config) float64 { return c.VulBox.Rate }},
		{"IH_RATE", func(c Config) float64 { return c.IssueHunt.Rate }},
		{"GBF_RATE", func(c Config) float64 { return c.GObugfree.Rate }},
		{"INS_RATE", func(c Config) float64 { return c.Inspectiv.Rate }},
		{"CB_RATE", func(c Config) float64 { return c.CyberBay.Rate }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, bad := range []string{"NaN", "+Inf", "-Inf"} {
				t.Run(bad, func(t *testing.T) {
					cfg, err := Load(source(map[string]string{tc.name: bad}, nil))
					if err == nil {
						t.Error("non-finite rate was accepted")
					}
					if rate := tc.rate(cfg); math.IsNaN(rate) || math.IsInf(rate, 0) {
						t.Error("invalid input also escaped through the returned fallback configuration")
					}
				})
			}
			cfg, err := Load(source(map[string]string{tc.name: "1.25"}, nil))
			if err != nil || tc.rate(cfg) != 1.25 {
				t.Fatalf("valid finite rate was rejected or changed: %v", err)
			}
		})
	}
}
