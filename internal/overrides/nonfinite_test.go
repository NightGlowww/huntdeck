package overrides

import (
	"context"
	"errors"
	"math"
	"reflect"
	"testing"
)

func TestSavingNonFiniteRateKeepsTheStoredConfiguration(t *testing.T) {
	for _, bad := range []string{"NaN", "+Inf", "-Inf"} {
		t.Run(bad, func(t *testing.T) {
			ctx := context.Background()
			saved, st, _ := newSaved(t, nil)
			if err := saved.Save(ctx, map[string]*string{"BC_RATE": ptr("1.25")}); err != nil {
				t.Fatal(err)
			}
			before, err := st.AppSettings(ctx)
			if err != nil {
				t.Fatal(err)
			}
			var invalid ValidationError
			if err = saved.Save(ctx, map[string]*string{"BC_RATE": ptr(bad)}); !errors.As(err, &invalid) {
				t.Errorf("non-finite Save did not return validation failure: %v", err)
			}
			after, err := st.AppSettings(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(before, after) {
				t.Error("non-finite input changed stored values or update timestamps")
			}
			cfg, err := saved.Config(ctx)
			if err != nil || math.IsNaN(cfg.Bugcrowd.RatePerSecond) || math.IsInf(cfg.Bugcrowd.RatePerSecond, 0) || cfg.Bugcrowd.RatePerSecond != 1.25 {
				t.Errorf("rejected edit changed the effective request rate: %v", err)
			}
		})
	}
}
