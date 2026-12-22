package main

import (
	"bytes"
	"context"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/db"
	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/scope"
	"github.com/mdpsec/huntdeck/internal/store"
)

func queueCLIFixture(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	d, err := db.Open(ctx, filepath.Join(dir, "huntdeck.db"))
	if err != nil {
		t.Fatal(err)
	}
	migrations, err := db.Migrations()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Migrate(ctx, migrations, dir, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	s := store.New(d, func() time.Time { return now })
	var scores []store.HuntScore
	var targets []store.TargetScore
	if err := s.Write(ctx, func(tx *store.Tx) error {
		for _, p := range []struct {
			source, handle string
			paying         bool
		}{{"hackerone", "alpha", true}, {"bugcrowd", "beta", true}, {"hackerone", "gamma", false}} {
			id, err := tx.UpsertProgram(ctx, p.source, platform.Program{Handle: p.handle, Name: p.handle, State: "open", OffersBounty: p.paying})
			if err != nil {
				return err
			}
			for i := 0; i < 2; i++ {
				value := p.handle + []string{"-a.example.com", "-b.example.com"}[i]
				entry, err := tx.InsertEntry(ctx, id, value, value, platform.ScopeEntry{InScope: true, AssetType: "domain", Identifier: value, BountyEligible: p.paying}, true)
				if err != nil {
					return err
				}
				if err := tx.ReplaceTargets(ctx, entry, scope.Targets("domain", value)); err != nil {
					return err
				}
				targets = append(targets, store.TargetScore{ProgramID: id, Kind: "domain", Value: value, Bounty: p.paying, Score: 70, AddedAt: now})
			}
			scores = append(scores, store.HuntScore{ProgramID: id, Detail: store.HuntDetail{Score: 70, At: now, Parts: []store.HuntPart{{Key: "fresh", Weight: .35}, {Key: "competition", Score: 70, Weight: .3, Known: true}, {Key: "payout", Score: 70, Weight: .25, Known: true}, {Key: "response", Score: 70, Weight: .1, Known: true}}}})
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveHuntScores(ctx, scores, targets); err != nil {
		t.Fatal(err)
	}
	if _, err := d.W.ExecContext(ctx, `UPDATE programs SET test_no_automation=1 WHERE handle='alpha'`); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkHandedOff(ctx, []store.ScanCandidate{{Target: "alpha-a.example.com", Platform: "hackerone", Handle: "alpha"}}, "fixture-task"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetHandoffState(ctx, "fixture-task", "done", 3, now); err != nil {
		t.Fatal(err)
	}
	if err := s.RefreshHuntQueue(ctx, now); err != nil {
		t.Fatal(err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestQueueV2FiltersNeverFallback(t *testing.T) {
	dir := queueCLIFixture(t)
	for _, test := range []struct {
		name            string
		args            []string
		want, forbidden string
	}{
		{"saved_kind_empty", []string{"--kind", "cidr"}, "no targets match", ".example.com"},
		{"fresh_kind_empty", []string{"--fresh", "--kind", "cidr"}, "no targets match", ".example.com"},
		{"saved_platform_empty", []string{"--platform", "unknown"}, "no targets match", ".example.com"},
		{"fresh_platform_empty", []string{"--fresh", "--platform", "unknown"}, "no targets match", ".example.com"},
		{"saved_program", []string{"--program", "bugcrowd/beta"}, "beta-a.example.com", "alpha-a.example.com"},
		{"fresh_program", []string{"--fresh", "--program", "bugcrowd/beta"}, "beta-a.example.com", "alpha-a.example.com"},
		{"fresh_paying", []string{"--fresh", "--paying"}, "beta-a.example.com", "gamma-a.example.com"},
		{"fresh_scanned", []string{"--fresh", "--scanned", "no"}, "beta-a.example.com", "alpha-a.example.com"},
		{"saved_explain_filter", []string{"--explain", "--program", "bugcrowd/beta"}, "quality", "alpha-a.example.com"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var out, stderr bytes.Buffer
			args := append([]string{"--data", dir}, test.args...)
			code := queueCmd(args, &out, &stderr)
			if code != 0 {
				t.Fatalf("code=%d: %s", code, stderr.String())
			}
			if !strings.Contains(out.String(), test.want) || strings.Contains(out.String(), test.forbidden) {
				t.Fatalf("filter leaked or lost its result: %s", out.String())
			}
		})
	}
}

func TestQueueV2SavedAndFreshExplainKeepTheirEvidence(t *testing.T) {
	dir := queueCLIFixture(t)
	ctx := context.Background()
	d, err := db.Open(ctx, filepath.Join(dir, "huntdeck.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.W.ExecContext(ctx, `UPDATE hunt_queue SET score=12.3,factors='[{"Name":"saved-evidence","Value":0.123,"Weight":1,"Effect":0.123,"Known":true}]' WHERE value='alpha-a.example.com'`); err != nil {
		t.Fatal(err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	var saved, stderr bytes.Buffer
	if code := queueCmd([]string{"--data", dir, "--program", "hackerone/alpha", "--scanned", "yes", "--explain"}, &saved, &stderr); code != 0 {
		t.Fatal(stderr.String())
	}
	if !strings.Contains(saved.String(), "12.3") || !strings.Contains(saved.String(), "saved-evidence") {
		t.Fatalf("saved explanation recomputed: %s", saved.String())
	}
	var fresh bytes.Buffer
	if code := queueCmd([]string{"--data", dir, "--program", "hackerone/alpha", "--scanned", "yes", "--fresh", "--explain"}, &fresh, &stderr); code != 0 {
		t.Fatal(stderr.String())
	}
	found := false
	for _, line := range strings.Split(fresh.String(), "\n") {
		if strings.Contains(line, "readiness") && strings.Contains(line, "value 0.34") {
			found = true
		}
	}
	if !found || strings.Contains(fresh.String(), "saved-evidence") {
		t.Fatalf("fresh explanation lost no-automation: %s", fresh.String())
	}
	var marker bytes.Buffer
	if code := queueCmd([]string{"--data", dir, "--program", "hackerone/alpha", "--scanned", "yes", "--fresh"}, &marker, &stderr); code != 0 {
		t.Fatal(stderr.String())
	}
	if !strings.Contains(marker.String(), "already scanned: the scanner finished it") {
		t.Fatalf("fresh output lost scanner state: %s", marker.String())
	}
}

func TestQueueV2RejectsAmbiguousProgramAndPositionals(t *testing.T) {
	dir := queueCLIFixture(t)
	cases := []struct {
		name string
		args []string
	}{
		{"empty program", []string{"--program="}},
		{"duplicate program", []string{"--program=hackerone/alpha", "--program=bugcrowd/beta"}},
		{"duplicate mixed spelling", []string{"-program", "hackerone/alpha", "--program=hackerone/alpha"}},
		{"extra slash", []string{"--program=fake/acme/other"}},
		{"missing platform", []string{"--program=/alpha"}},
		{"missing handle", []string{"--program=hackerone/"}},
		{"query fragment", []string{"--program=hackerone/alpha?tab=scope"}},
		{"fragment", []string{"--program=hackerone/alpha#scope"}},
		{"backslash", []string{"--program=hackerone/alpha\\beta"}},
		{"nul", []string{"--program=hackerone/alpha\x00other"}},
		{"newline", []string{"--program=hackerone/alpha\nother"}},
		{"positional age", []string{"--fresh", "7d"}},
		{"trailing positional", []string{"--program=hackerone/alpha", "extra"}},
		{"explicit positional separator", []string{"--", "7d"}},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			var out, stderr bytes.Buffer
			code := queueCmd(append([]string{"--data", dir}, test.args...), &out, &stderr)
			if code != 2 || out.Len() != 0 || stderr.Len() == 0 {
				t.Fatalf("invalid selection was not rejected before reading results: code=%d stdout=%q stderr=%q", code, out.String(), stderr.String())
			}
		})
	}
}

func TestQueueV2AddedWindowMatchesSavedAndFresh(t *testing.T) {
	dir := queueCLIFixture(t)
	ctx := context.Background()
	d, err := db.Open(ctx, filepath.Join(dir, "huntdeck.db"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if _, err := d.W.ExecContext(ctx, `UPDATE target_scores SET added_at=? WHERE value='alpha-a.example.com'`, now.AddDate(0, 0, -30).Format(store.TimeFormat)); err != nil {
		t.Fatal(err)
	}
	if _, err := d.W.ExecContext(ctx, `UPDATE target_scores SET added_at=? WHERE value='alpha-b.example.com'`, now.AddDate(0, 0, -2).Format(store.TimeFormat)); err != nil {
		t.Fatal(err)
	}
	// The stored best target is older: date filtering must precede choosing one.
	if _, err := d.W.ExecContext(ctx, `UPDATE hunt_queue SET score=99 WHERE value='alpha-a.example.com'`); err != nil {
		t.Fatal(err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	for _, fresh := range []bool{false, true} {
		run := func(extra ...string) (int, string, string) {
			var out, stderr bytes.Buffer
			args := []string{"--data", dir, "--program=hackerone/alpha"}
			if fresh {
				args = append(args, "--fresh")
			}
			args = append(args, extra...)
			code := queueCmd(args, &out, &stderr)
			return code, out.String(), stderr.String()
		}
		code, unfiltered, errText := run()
		if code != 0 || !strings.Contains(unfiltered, "alpha-a.example.com") || !strings.Contains(unfiltered, "alpha-b.example.com") {
			t.Fatalf("fresh=%t fixture missing rows: %d %s %s", fresh, code, unfiltered, errText)
		}
		code, filtered, errText := run("--added=7d", "--one")
		if code != 0 || strings.Contains(filtered, "alpha-a.example.com") || !strings.Contains(filtered, "alpha-b.example.com") {
			t.Fatalf("fresh=%t added window lost or broadened its selection: %d %s %s", fresh, code, filtered, errText)
		}
		code, empty, errText := run("--added=1d")
		if code != 0 || !strings.Contains(empty, "no targets match") || strings.Contains(empty, ".example.com") {
			t.Fatalf("fresh=%t empty date window leaked: %d %s %s", fresh, code, empty, errText)
		}
		for _, bad := range []string{"0d", "-7d", "7xd", "seven"} {
			code, out, stderr := run("--added=" + bad)
			if code != 2 || out != "" || !strings.Contains(stderr, "added") {
				t.Fatalf("invalid added %q: %d %q %q", bad, code, out, stderr)
			}
		}
	}
}

func TestQueueV2PayingAndBountyAreDifferentFilters(t *testing.T) {
	dir := queueCLIFixture(t)
	ctx := context.Background()
	d, err := db.Open(ctx, filepath.Join(dir, "huntdeck.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.W.ExecContext(ctx, `UPDATE scope_entries SET bounty_eligible=0 WHERE identifier='alpha-b.example.com'`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.W.ExecContext(ctx, `UPDATE target_scores SET bounty=0 WHERE value='alpha-b.example.com'`); err != nil {
		t.Fatal(err)
	}
	s := store.New(d, time.Now)
	if err := s.RefreshHuntQueue(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	for _, fresh := range []bool{false, true} {
		for _, test := range []struct {
			flags  []string
			unpaid bool
		}{
			{[]string{"--paying"}, true},
			{[]string{"--bounty"}, false},
			{[]string{"--paying", "--bounty"}, false},
		} {
			var out, stderr bytes.Buffer
			args := []string{"--data", dir, "--program=hackerone/alpha"}
			if fresh {
				args = append(args, "--fresh")
			}
			args = append(args, test.flags...)
			if code := queueCmd(args, &out, &stderr); code != 0 {
				t.Fatalf("fresh=%t flags=%v: code=%d %s", fresh, test.flags, code, stderr.String())
			}
			if !strings.Contains(out.String(), "alpha-a.example.com") || strings.Contains(out.String(), "alpha-b.example.com") != test.unpaid {
				t.Fatalf("fresh=%t flags=%v: unexpected selection %s", fresh, test.flags, out.String())
			}
			if test.unpaid && !strings.Contains(out.String(), "this target is not bounty-eligible") {
				t.Fatal("program-level paying filter hid the unpaid target warning")
			}
		}
	}
}

func TestQueueReadyFiltersBlockersAndNeverFallsBack(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	d, err := db.Open(ctx, filepath.Join(dir, "huntdeck.db"))
	if err != nil {
		t.Fatal(err)
	}
	migrations, err := db.Migrations()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Migrate(ctx, migrations, dir, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	s := store.New(d, func() time.Time { return now })
	var scores []store.HuntScore
	var targets []store.TargetScore
	if err := s.Write(ctx, func(tx *store.Tx) error {
		specs := []struct {
			handle string
			policy string
			hosts  []string
		}{
			{
				handle: "saas",
				policy: "Sign up for a free account to test our staging environment.",
				hosts:  []string{"app.saas.example.com", "gw.us-east-1.saas.example.com"},
			},
			{
				handle: "aiban",
				policy: "Sign up for a free account. This program prohibits AI agents.",
				hosts:  []string{"app.aiban.example.com"},
			},
			{
				handle: "coupon",
				policy: "Email security@example.com for a coupon to obtain a trial account.",
				hosts:  []string{"app.coupon.example.com"},
			},
			{
				handle: "otp",
				policy: "SMS OTP is required to sign up for a free account.",
				hosts:  []string{"app.otp.example.com"},
			},
		}
		for _, sp := range specs {
			id, err := tx.UpsertProgram(ctx, "hackerone", platform.Program{
				Handle:       sp.handle,
				Name:         sp.handle,
				State:        "open",
				OffersBounty: true,
				Policy:       sp.policy,
			})
			if err != nil {
				return err
			}
			for _, host := range sp.hosts {
				entry, err := tx.InsertEntry(ctx, id, host, host, platform.ScopeEntry{
					InScope:        true,
					AssetType:      "domain",
					Identifier:     host,
					BountyEligible: true,
				}, true)
				if err != nil {
					return err
				}
				if err := tx.ReplaceTargets(ctx, entry, scope.Targets("domain", host)); err != nil {
					return err
				}
				targets = append(targets, store.TargetScore{ProgramID: id, Kind: "domain", Value: host, Bounty: true, Score: 70, AddedAt: now})
			}
			scores = append(scores, store.HuntScore{ProgramID: id, Detail: store.HuntDetail{
				Score: 70,
				At:    now,
				Parts: []store.HuntPart{
					{Key: "fresh", Weight: .35},
					{Key: "competition", Score: 70, Weight: .3, Known: true},
					{Key: "payout", Score: 70, Weight: .25, Known: true},
					{Key: "response", Score: 70, Weight: .1, Known: true},
				},
			}})
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveHuntScores(ctx, scores, targets); err != nil {
		t.Fatal(err)
	}
	if err := s.RefreshHuntQueue(ctx, now); err != nil {
		t.Fatal(err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}

	for _, fresh := range []bool{false, true} {
		mode := "saved"
		if fresh {
			mode = "fresh"
		}
		t.Run(mode, func(t *testing.T) {
			run := func(extra ...string) string {
				t.Helper()
				var out, stderr bytes.Buffer
				args := []string{"--data", dir}
				if fresh {
					args = append(args, "--fresh")
				}
				args = append(args, extra...)
				if code := queueCmd(args, &out, &stderr); code != 0 {
					t.Fatalf("code=%d stderr=%s", code, stderr.String())
				}
				return out.String()
			}

			readyOut := run("--ready")
			if !strings.Contains(readyOut, "app.saas.example.com") {
				t.Fatalf("--ready dropped ready target: %s", readyOut)
			}
			for _, blocked := range []string{
				"gw.us-east-1.saas.example.com",
				"app.aiban.example.com",
				"app.coupon.example.com",
				"app.otp.example.com",
			} {
				if strings.Contains(readyOut, blocked) {
					t.Errorf("--ready leaked blocked target %s:\n%s", blocked, readyOut)
				}
			}

			for _, handle := range []string{"aiban", "coupon", "otp"} {
				emptyOut := run("--program", "hackerone/"+handle, "--ready")
				if !strings.Contains(emptyOut, "no targets match these filters") || strings.Contains(emptyOut, ".example.com") {
					t.Fatalf("--ready on %s fell back to unfiltered rows: %s", handle, emptyOut)
				}
			}
		})
	}
}

func TestQueueArtexFiltersAndNeverFallsBack(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	d, err := db.Open(ctx, filepath.Join(dir, "huntdeck.db"))
	if err != nil {
		t.Fatal(err)
	}
	migrations, err := db.Migrations()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Migrate(ctx, migrations, dir, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	s := store.New(d, func() time.Time { return now })
	maxBounty := 5000.0
	rewardsJSON := `[{"scope":"All","low":{"min":100,"max":200},"medium":{"min":500,"max":1000},"high":{"min":1500,"max":3000},"critical":{"min":3000,"max":5000}}]`
	var scores []store.HuntScore
	var targets []store.TargetScore
	if err := s.Write(ctx, func(tx *store.Tx) error {
		specs := []struct {
			handle    string
			policy    string
			assetType string
			target    string
		}{
			{
				handle:    "clean",
				policy:    "Self-register a free account to test our production web app.",
				assetType: "domain",
				target:    "app.acme.example",
			},
			{
				handle:    "captcha",
				policy:    "Self-register a free account to test. Cloudflare Turnstile is enabled on login.",
				assetType: "domain",
				target:    "captcha.example.com",
			},
			{
				handle:    "static",
				policy:    "Self-register a free account to test.",
				assetType: "url",
				target:    "https://example.net/blog/welcome",
			},
			{
				handle:    "zerovalid",
				policy:    "Self-register a free account to test.",
				assetType: "domain",
				target:    "zero.example.com",
			},
		}
		for _, sp := range specs {
			id, err := tx.UpsertProgram(ctx, "hackerone", platform.Program{
				Handle:       sp.handle,
				Name:         sp.handle,
				State:        "open",
				OffersBounty: true,
				BountyMax:    &maxBounty,
				Currency:     "USD",
				Policy:       sp.policy,
			})
			if err != nil {
				return err
			}
			entry, err := tx.InsertEntry(ctx, id, sp.target, sp.target, platform.ScopeEntry{
				InScope:        true,
				AssetType:      sp.assetType,
				Identifier:     sp.target,
				BountyEligible: true,
			}, true)
			if err != nil {
				return err
			}
			if err := tx.ReplaceTargets(ctx, entry, scope.Targets(sp.assetType, sp.target)); err != nil {
				return err
			}
			targets = append(targets, store.TargetScore{ProgramID: id, Kind: sp.assetType, Value: sp.target, Bounty: true, Score: 80, AddedAt: now})
			scores = append(scores, store.HuntScore{ProgramID: id, Detail: store.HuntDetail{
				Score: 80,
				At:    now,
				Parts: []store.HuntPart{
					{Key: "fresh", Weight: .35},
					{Key: "competition", Score: 70, Weight: .3, Known: true},
					{Key: "payout", Score: 70, Weight: .25, Known: true},
					{Key: "response", Score: 70, Weight: .1, Known: true},
				},
			}})
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.W.ExecContext(ctx, `UPDATE programs SET rewards=?`, rewardsJSON); err != nil {
		t.Fatal(err)
	}
	ts := now.Format(store.TimeFormat)
	if _, err := d.W.ExecContext(ctx, `INSERT INTO accepted_reports (program_id, report_id, submitted_at, accepted_at, bounty, before_window, first_seen_at, updated_at) SELECT id, 'acc-1', ?, ?, 500, 0, ?, ? FROM programs WHERE handle IN ('clean','captcha','static','zerovalid')`, ts, ts, ts, ts); err != nil {
		t.Fatal(err)
	}
	if _, err := d.W.ExecContext(ctx, `INSERT INTO my_reports (platform, report_key, program_id, program_handle, title, state, submitted_at, first_seen_at, updated_at) SELECT 'hackerone', 'r-zero-1', id, handle, 'Informative check', 'informative', ?, ?, ? FROM programs WHERE handle='zerovalid'`, ts, ts, ts); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveHuntScores(ctx, scores, targets); err != nil {
		t.Fatal(err)
	}
	if err := s.RefreshHuntQueue(ctx, now); err != nil {
		t.Fatal(err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}

	for _, fresh := range []bool{false, true} {
		mode := "saved"
		if fresh {
			mode = "fresh"
		}
		t.Run(mode, func(t *testing.T) {
			run := func(extra ...string) string {
				t.Helper()
				var out, stderr bytes.Buffer
				args := []string{"--data", dir}
				if fresh {
					args = append(args, "--fresh")
				}
				args = append(args, extra...)
				if code := queueCmd(args, &out, &stderr); code != 0 {
					t.Fatalf("code=%d stderr=%s", code, stderr.String())
				}
				return out.String()
			}

			artexOut := run("--artex")
			if !strings.Contains(artexOut, "app.acme.example") {
				t.Fatalf("--artex dropped ARTEX-ready target: %s", artexOut)
			}
			for _, blocked := range []string{
				"captcha.example.com",
				"https://example.net/blog/welcome",
				"zero.example.com",
			} {
				if strings.Contains(artexOut, blocked) {
					t.Errorf("--artex leaked non-ready target %s:\n%s", blocked, artexOut)
				}
			}

			for _, handle := range []string{"captcha", "static", "zerovalid"} {
				emptyOut := run("--program", "hackerone/"+handle, "--artex")
				if !strings.Contains(emptyOut, "no targets match these filters") || strings.Contains(emptyOut, "app.acme.example") || strings.Contains(emptyOut, "example.com") || strings.Contains(emptyOut, "example.net") {
					t.Fatalf("--artex on %s fell back to unfiltered rows: %s", handle, emptyOut)
				}
			}

			emptyPlatform := run("--platform", "bugcrowd", "--artex")
			if !strings.Contains(emptyPlatform, "no targets match these filters") || strings.Contains(emptyPlatform, "app.acme.example") {
				t.Fatalf("--artex on unmatched platform fell back to unfiltered rows: %s", emptyPlatform)
			}
		})
	}
}
