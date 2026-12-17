package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/mdpsec/huntdeck/internal/db"
	"github.com/mdpsec/huntdeck/internal/huntqueue"
	"github.com/mdpsec/huntdeck/internal/huntscore"
	"github.com/mdpsec/huntdeck/internal/store"
)

// backtestCmd reports observed ranking proxies, not personal earning forecasts
// or an automatic promotion decision. The same mature, versioned cuts are used
// for both rankings; incomplete or legacy history is explicitly excluded.
func backtestCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("backtest", flag.ContinueOnError)
	fs.SetOutput(stderr)
	data := fs.String("data", "", "data directory (default $HUNTDECK_DATA_DIR, else ./data)")
	top := fs.Int("top", 10, "programs per ranking (1..100)")
	horizon := fs.Duration("horizon", store.DefaultEvaluationHorizon, "completed outcome window in whole days after each daily cut")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 || *top < 1 || *top > 100 || *horizon <= 0 || *horizon%(24*time.Hour) != 0 {
		fmt.Fprintln(stderr, "huntdeck backtest: top must be 1..100, horizon must span positive whole UTC days, and no positional arguments are accepted")
		return 2
	}
	dir := *data
	if dir == "" {
		dir = os.Getenv("HUNTDECK_DATA_DIR")
	}
	if dir == "" {
		dir = "data"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	d, err := db.OpenReadOnly(ctx, filepath.Join(dir, "huntdeck.db"))
	if err != nil {
		fmt.Fprintf(stderr, "huntdeck backtest: %v\n", err)
		return 1
	}
	defer func() { _ = d.Close() }()
	s := store.New(d, time.Now)
	if err := runBacktest(ctx, s, *top, *horizon, time.Now().UTC(), stdout); err != nil {
		fmt.Fprintf(stderr, "huntdeck backtest: %v\n", err)
		return 1
	}
	return 0
}

func runBacktest(ctx context.Context, s *store.Store, top int, horizon time.Duration, now time.Time, out io.Writer) error {
	settings, err := s.Settings(ctx, huntscore.PresetSetting)
	if err != nil {
		return err
	}
	models := store.RankingModels{HuntScore: huntscore.ModelVersion, HuntQueue: huntqueue.ModelVersion, Preset: huntscore.FindPreset(settings[huntscore.PresetSetting]).Key}
	status, err := s.RankingEvaluationStatus(ctx, now, horizon, models)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "cuts available (days with HuntScore): %d\nqueue cuts available (days with a queue snapshot): %d\n", status.ScoreDays, status.QueueDays)
	fmt.Fprintf(out, "models: %s / %s; preset: %s; outcome horizon: %s\n", models.HuntScore, models.HuntQueue, models.Preset, horizon)
	fmt.Fprintf(out, "excluded cuts: legacy=%d, unpaired=%d, incompatible=%d, immature=%d\n", status.LegacyDays, status.UnpairedDays, status.IncompatibleDays, status.ImmatureDays)
	fmt.Fprintf(out, "matched mature cuts: %d (daily outcomes start the following UTC day)\n", status.MatureCuts)
	if !status.NextMatureAt.IsZero() {
		fmt.Fprintf(out, "next compatible window completes: %s\n", status.NextMatureAt.Format(time.RFC3339))
	}
	fmt.Fprintln(out, "Amounts: approximate USD at the fixed ranking conversion rates, using the program currency saved at the cut; report-level denomination is not stored.")
	fmt.Fprintln(out, "Outcome proxy: latest shown bounty totals for reports accepted or resolved in the window; bounty-only records use their recorded award-activity date, not an exact resolution date. These are not timed cash payments.")
	fmt.Fprintln(out, "Coverage: feed markers do not certify continuous collection, untruncated history or visible amounts. Missing outcomes remain unknown; precision bounds include unknown selected outcomes.")
	var hsTotal, qTotal, total float64
	compared, informative, unknown, invalid := 0, 0, 0, 0
	hidden, ambiguous, merged := 0, 0, 0
	for _, cut := range status.Cuts {
		if cut.State != "ready" {
			fmt.Fprintf(out, "%s  excluded: %s\n", cut.Day, cut.State)
			continue
		}
		scores, err := s.EvaluationScores(ctx, cut.Day)
		if err != nil {
			return fmt.Errorf("%s HuntScore snapshot: %w", cut.Day, err)
		}
		queue, err := s.QueueOn(ctx, cut.Day)
		if err != nil {
			return fmt.Errorf("%s queue snapshot: %w", cut.Day, err)
		}
		paid, err := s.EvaluationBounties(ctx, cut.Day, cut.Start, cut.End)
		if err != nil {
			return err
		}
		hsOrder, qOrder, err := evaluationOrder(scores, queue)
		if err != nil {
			return fmt.Errorf("%s: %w", cut.Day, err)
		}
		if len(hsOrder) == 0 {
			fmt.Fprintf(out, "%s  no eligible programs at the cut; no comparison\n", cut.Day)
			continue
		}
		n := min(top, len(hsOrder))
		hs, qm := rankingMetrics(hsOrder, paid, n), rankingMetrics(qOrder, paid, n)
		observed := outcomeTotal(paid)
		fmt.Fprintf(out, "%s [%s, %s)  eligible=%d, observed reports=%d, known-positive reports=%d\n", cut.Day, cut.Start.Format(time.DateOnly), cut.End.Format(time.RFC3339), len(hsOrder), paid.ObservedReports, paid.PaidReports)
		fmt.Fprintf(out, "  sources: accepted=%d, resolved=%d, bounty-activity=%d; merged duplicates=%d, ambiguous time=%d, amount unavailable=%d, excluded currency=%d, invalid=%d\n", paid.AcceptedReports, paid.ResolvedReports, paid.BountyActivityReports, paid.DuplicatesMerged, paid.ExcludedAmbiguousTimeReports, paid.UnknownAmountReports, paid.ExcludedCurrencyReports, paid.ExcludedInvalidReports)
		printOutcomeCoverage(out, paid)
		printRankingMetrics(out, "HuntScore", n, hs, observed)
		printRankingMetrics(out, "HuntQueue", n, qm, observed)
		compared++
		if observed > 0 {
			informative++
		}
		hsTotal += hs.CaptureUSD
		qTotal += qm.CaptureUSD
		total += observed
		unknown += paid.ExcludedCurrencyReports
		invalid += paid.ExcludedInvalidReports
		hidden += paid.UnknownAmountReports
		ambiguous += paid.ExcludedAmbiguousTimeReports
		merged += paid.DuplicatesMerged
	}
	if informative > 0 {
		fmt.Fprintf(out, "\nshared-cut totals over %d cut(s), %d with observed USD bounties: HuntScore $%.2f, HuntQueue $%.2f, available shown $%.2f\n", compared, informative, hsTotal, qTotal, total)
	} else {
		fmt.Fprintf(out, "\nshared-cut outcomes over %d cut(s): capture/NDCG unknown (no convertible observed amounts)\n", compared)
	}
	fmt.Fprintf(out, "outcome accounting: unknown currency=%d, invalid amount=%d, amount unavailable=%d, ambiguous time=%d, merged duplicates=%d\n", unknown, invalid, hidden, ambiguous, merged)
	fmt.Fprintln(out, "Validation: not established. Daily windows can overlap and count the same bounty more than once; these descriptive comparisons are not independent trials or expected personal earnings. Public report coverage varies by platform.")
	if compared == 0 {
		fmt.Fprintln(out, "No compatible completed comparison yet; keep collecting versioned snapshots and outcomes.")
	}
	return nil
}
