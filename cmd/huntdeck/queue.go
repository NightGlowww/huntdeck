package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/mdpsec/huntdeck/internal/db"
	"github.com/mdpsec/huntdeck/internal/huntqueue"
	"github.com/mdpsec/huntdeck/internal/store"
)

// queueCmd prints evidence-based target priorities, preserving filters and the
// distinction between a saved ranking and an explicit fresh computation.
func queueCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("queue", flag.ContinueOnError)
	fs.SetOutput(stderr)
	data := fs.String("data", "", "data directory (default $HUNTDECK_DATA_DIR, else ./data)")
	limit := fs.Int("limit", 20, "how many to print")
	candidates := fs.Int("candidates", 2000, "maximum ranked targets to retain after scoring all eligible targets")
	platform := fs.String("platform", "", "only this platform")
	var program string
	programSet := false
	fs.Func("program", "only this program (one non-empty platform/handle)", func(value string) error {
		if programSet || value == "" {
			return fmt.Errorf("program must be one non-empty platform/handle reference")
		}
		programSet = true
		p, h, ok := strings.Cut(value, "/")
		if !ok || p == "" || h == "" || strings.ContainsAny(p+h, "/\\?#\x00\r\n") {
			return fmt.Errorf("program must be platform/handle")
		}
		program = value
		return nil
	})
	one := fs.Bool("one", false, "keep each program's best matching target")
	scanned := fs.String("scanned", "", "only targets already handed off (yes) or not handed off (no)")
	kind := fs.String("kind", "", "only this kind of asset (domain, wildcard, url, ip, cidr)")
	paying := fs.Bool("paying", false, "only targets on programs that pay bounties")
	bounty := fs.Bool("bounty", false, "only bounty-eligible targets on paying programs")
	ready := fs.Bool("ready", false, "only Go-ready targets without account, phone/OTP, coupon or automation blockers")
	artex := fs.Bool("artex", false, "only ARTEX execution-ready targets (2-account HTTP/API production scope excluding downloads/binaries/staging/testnet, verified 90d payouts, no OTP/CAPTCHA/0-valid friction)")
	added := fs.String("added", "", "only targets added within this many days (e.g. 7d)")
	fresh := fs.Bool("fresh", false, "skip the materialised table and compute now (for timing)")
	explain := fs.Bool("explain", false, "show the saved factor breakdown; use --fresh to recompute")
	if err := fs.Parse(args); err != nil {
		if err != nil && args != nil && len(args) > 0 && args[0] == "-h" {
			return 0
		}
		return 2
	}
	if *limit <= 0 || *candidates <= 0 {
		fmt.Fprintln(stderr, "huntdeck queue: limit and candidates must be positive")
		return 2
	}
	if *scanned != "" && *scanned != "yes" && *scanned != "no" {
		fmt.Fprintln(stderr, "huntdeck queue: scanned must be yes or no")
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "huntdeck queue: unexpected positional arguments; use --added=7d for an age window")
		return 2
	}
	if *added != "" {
		if _, ok := store.AddedDays(*added); !ok {
			fmt.Fprintln(stderr, "huntdeck queue: added must be a number of days, like 7d")
			return 2
		}
	}

	dir := *data
	if dir == "" {
		dir = os.Getenv("HUNTDECK_DATA_DIR")
	}
	if dir == "" {
		dir = "data"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	d, err := db.Open(ctx, dir+"/huntdeck.db")
	if err != nil {
		fmt.Fprintf(stderr, "huntdeck queue: %v\n", err)
		return 1
	}
	defer func() { _ = d.Close() }()

	now := time.Now()
	s := store.New(d, func() time.Time { return now })
	filter := store.QueueFilter{Platform: *platform, Program: program, Kind: *kind, Paying: *paying, BountyOnly: *bounty, Ready: *ready, Artex: *artex, OnePerProgram: *one, Scanned: *scanned, Added: *added}
	if !*fresh {
		rows, computed, err := s.HuntQueueTop(ctx, filter, *limit, 0)
		if err != nil {
			fmt.Fprintf(stderr, "huntdeck queue: %v\n", err)
			return 1
		}
		if computed.IsZero() {
			fmt.Fprintln(stdout, "queue is not built yet: run huntdeck score, or use --fresh")
			return 0
		}
		fmt.Fprintf(stdout, "materialised %s ago (rebuild: huntdeck score)\n", time.Since(computed).Round(time.Minute))
		if len(rows) == 0 {
			fmt.Fprintln(stdout, "no targets match these filters")
			return 0
		}
		if *explain {
			printMaterialisedExplain(stdout, rows)
		} else {
			printMaterialised(stdout, rows)
		}
		return 0
	}
	rows, err := s.QueueCandidatesFiltered(ctx, filter, *candidates)
	if err != nil {
		fmt.Fprintf(stderr, "huntdeck queue: %v\n", err)
		return 1
	}
	if len(rows) == 0 {
		fmt.Fprintln(stdout, "no targets match these filters")
		return 0
	}

	all := make([]queueRow, 0, len(rows))
	for _, in := range rows {
		res := huntqueue.Score(in.ScoringInputs(now))
		all = append(all, queueRow{in, res})
	}

	n := min(*limit, len(all))
	if *explain {
		printExplain(stdout, all[:n], now)
		return 0
	}
	printQueue(stdout, all[:n])
	return 0
}

// queueRow is one ranked target: what it is, and how it scored.
type queueRow struct {
	in  store.QueueInput
	res huntqueue.Result
}

func printQueue(w io.Writer, rows []queueRow) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "#\tscore\tprogram\ttarget\twhy")
	for i, r := range rows {
		why := ""
		if n := min(2, len(r.res.Reasons)); n > 0 {
			why = strings.Join(huntqueue.English(r.res.Reasons[:n]), " · ")
		}
		fmt.Fprintf(tw, "%d\t%.1f\t%s/%s\t%s %s\t%s\n", i+1, r.res.Score, r.in.Platform, r.in.Handle, r.in.Kind, r.in.Value, why)
	}
	_ = tw.Flush()
}

// printMaterialised prints rows that came from the hunt_queue table.
func printMaterialised(w io.Writer, rows []store.HuntQueueRow) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "#\tscore\tprogram\ttarget\twhy")
	for i, r := range rows {
		why := ""
		if len(r.Reasons) > 0 {
			why = strings.Join(huntqueue.English(r.Reasons[:min(2, len(r.Reasons))]), " · ")
		}
		fmt.Fprintf(tw, "%d\t%.1f\t%s/%s\t%s %s\t%s\n", i+1, r.Score, r.Platform, r.Handle, r.Kind, r.Value, why)
	}
	_ = tw.Flush()
}

// printExplain shows what each factor did to a row's score: the multiplier it
// applied and what that cost. The multipliers of a row multiply back to its
// score, so the biggest loss is the one to fix first.
func printExplain(w io.Writer, rows []queueRow, now time.Time) {
	for i, r := range rows {
		fmt.Fprintf(w, "%d  %.1f  %s/%s  %s %s\n", i+1, r.res.Score, r.in.Platform, r.in.Handle, r.in.Kind, r.in.Value)
		_, factors := huntqueue.Explain(r.in.ScoringInputs(now))
		for _, f := range factors {
			fmt.Fprintf(w, "    %-11s value %.2f × weight %.2f → × %.2f  (−%d%%)\n", f.Name, f.Value, f.Weight, f.Effect, int((1-f.Effect)*100+0.5))
		}
	}
}

func printMaterialisedExplain(w io.Writer, rows []store.HuntQueueRow) {
	for i, r := range rows {
		fmt.Fprintf(w, "%d  %.1f  %s/%s  %s %s\n", i+1, r.Score, r.Platform, r.Handle, r.Kind, r.Value)
		if len(r.Factors) == 0 {
			fmt.Fprintln(w, "  saved factors unavailable: use --fresh --explain")
			continue
		}
		for _, f := range r.Factors {
			fmt.Fprintf(w, "  %-12s value=%.3f weight=%.2f effect=%.3f known=%t samples=%d\n", f.Name, f.Value, f.Weight, f.Effect, f.Known, f.Samples)
		}
		fmt.Fprintln(w)
	}
}
