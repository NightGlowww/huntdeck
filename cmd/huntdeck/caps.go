package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/config"
	"github.com/mdpsec/huntdeck/internal/jev"
	"github.com/mdpsec/huntdeck/internal/platform/bugcrowd"
	"github.com/mdpsec/huntdeck/internal/scanhandoff"
	"github.com/mdpsec/huntdeck/internal/scopesentry"
	"github.com/mdpsec/huntdeck/internal/store"
)

// bugcrowdCaps prints what Bugcrowd allows this account to submit: the weekly
// cap and what is left of it, the acceptance rate against the threshold that
// lifts the cap, and when a reassessment is due.
//
// It reads one engagement's submission page, because that page is where Bugcrowd
// renders the numbers - there is no API for them, and the researcher API only
// says no once the cap is hit.
func bugcrowdCapsCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("bugcrowd-caps", flag.ContinueOnError)
	handle := fs.String("engagement", "", "the engagement whose submission page to read (default: any open one)")
	pos, code, ok := parseFlags(fs, args, stderr)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		fmt.Fprintf(stderr, "bugcrowd-caps: unexpected arguments: %v\n", pos)
		return 2
	}
	ctx, stop := readOnlyContext(stderr)
	defer stop()
	app, ok := openApp(ctx, stderr, false)
	if !ok {
		return 1
	}
	defer app.close()

	caps, err := bugcrowdCaps(ctx, app.cfg, app.log, *handle)
	if err != nil {
		fmt.Fprintf(stderr, "bugcrowd-caps: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "submissions left: %d of %d this week\n", caps.WeeklyRemaining, caps.WeeklyCap)
	fmt.Fprintf(stdout, "acceptance rate: %.1f%% over %d days (%d evaluated, %d needed to judge), threshold %.0f%%\n",
		caps.AcceptanceRate, caps.WindowDays, caps.EvaluatedCount, caps.MinEvaluated, caps.Threshold)
	if caps.EarliestLiftAt != "" {
		fmt.Fprintf(stdout, "reassessed after: %s\n", caps.EarliestLiftAt)
	}
	if caps.AtCap {
		fmt.Fprintln(stdout, "at the cap: no submissions until the window moves")
	}
	return 0
}

// bugcrowdCaps reads the account's submission caps through the configured
// session. Both the command and the doctor use it, so they cannot drift.
func bugcrowdCaps(ctx context.Context, cfg config.Config, log *slog.Logger, handle string) (bugcrowd.SubmissionCaps, error) {
	var caps bugcrowd.SubmissionCaps
	runtimeCfg, opClient, _ := prepareOnePasswordRuntime(ctx, cfg, log)
	if opClient != nil {
		defer func() { _ = opClient.Close() }()
	}
	host := loginBrowser(runtimeCfg, "", log)
	defer func() { _ = host.Close() }()
	ps, err := buildPlatforms(runtimeCfg, host, loginSources(cfg, opClient))
	if err != nil {
		return caps, err
	}
	ps, err = pickPlatforms(ps, "bugcrowd")
	if err != nil {
		return caps, err
	}
	client, ok := ps[0].Platform.(*bugcrowd.Client)
	if !ok {
		return caps, fmt.Errorf("the bugcrowd platform is not a client")
	}
	return client.SubmissionCaps(ctx, handle)
}

// scanClearCmd forgets the handoffs HuntDeck recorded, so targets become
// candidates again. It is what makes a re-handoff possible after the scanner's
// own tasks are deleted: the scanner cannot be driven from here (its key has no
// delete tool), so the two halves are one command each.
// scanReconcileCmd reads what the scanner says about the tasks HuntDeck
// created and keeps the outcome: the one link the pipeline was missing.
func scanReconcileCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan-reconcile", flag.ContinueOnError)
	limit := fs.Int("limit", 50, "how many of the newest tasks to read")
	showTasks := fs.Bool("tasks", false, "print the tasks the pass walks, in its order")
	pos, code, ok := parseFlags(fs, args, stderr)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		fmt.Fprintf(stderr, "scan-reconcile: unexpected arguments: %v\n", pos)
		return 2
	}
	ctx, stop := readOnlyContext(stderr)
	defer stop()
	app, ok := openApp(ctx, stderr, false)
	if !ok {
		return 1
	}
	defer app.close()
	runtimeCfg, _ := resolveOnePasswordForCLI(ctx, app.cfg, app.log)
	if runtimeCfg.ScanURL == "" || runtimeCfg.ScanKey.Reveal() == "" {
		fmt.Fprintln(stderr, "scan-reconcile: no scanner configured; set it in Settings > Accounts > Scan handoff")
		return 1
	}
	client := &scopesentry.Client{BaseURL: runtimeCfg.ScanURL, Key: runtimeCfg.ScanKey.Reveal()}
	sum, err := scanhandoff.Reconcile(ctx, app.store, client, *limit, time.Now())
	if err != nil {
		fmt.Fprintf(stderr, "scan-reconcile: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "read %d of %d task(s): %d done, %d failed, %d gone\n",
		sum.Read, sum.Tasks, sum.Done, sum.Failed, sum.Gone)
	if sum.RateLimited {
		// A pass cut short is not a pass with nothing to do: say which it was.
		fmt.Fprintln(stdout, "the scanner asked us to slow down: the pass stopped early, the next one carries on")
	}
	// What the handoff table actually holds, per state: the queue reads this
	// column, and "the page says unread" needs a number to argue with.
	if states, err := app.store.HandoffStates(ctx); err == nil {
		keys := make([]string, 0, len(states))
		for k := range states {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			name := k
			if name == "" {
				name = "unread"
			}
			parts = append(parts, name+"="+strconv.Itoa(states[k]))
		}
		fmt.Fprintf(stdout, "targets by state: %s\n", strings.Join(parts, " "))
		if *showTasks {
			if tasks, terr := app.store.HandoffTasks(ctx, 15); terr == nil {
				for _, t := range tasks {
					state := t.State
					if state == "" {
						state = "(unread)"
					}
					checked := "never"
					if t.CheckedAt != nil {
						checked = t.CheckedAt.Format("15:04")
					}
					fmt.Fprintf(stdout, "  %s  rows=%-4d state=%-10s status=%-3d checked=%s\n", t.TaskID, t.Targets, state, t.Status, checked)
				}
			}
		}
		if n, err := app.store.HandoffsWithoutTask(ctx); err == nil && n > 0 {
			fmt.Fprintf(stdout, "without a task: %d (recorded with no receipt: no pass can read them)\n", n)
		}
	}
	return 0
}

func scanClearCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan-clear", flag.ContinueOnError)
	tasks := fs.String("task", "", "only this task id (comma separated); default every handoff")
	pos, code, ok := parseFlags(fs, args, stderr)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		fmt.Fprintf(stderr, "scan-clear: unexpected arguments: %v\n", pos)
		return 2
	}
	ctx, stop := readOnlyContext(stderr)
	defer stop()
	app, ok := openApp(ctx, stderr, false)
	if !ok {
		return 1
	}
	defer app.close()

	var ids []string
	if *tasks != "" {
		for _, id := range strings.Split(*tasks, ",") {
			if id = strings.TrimSpace(id); id != "" {
				ids = append(ids, id)
			}
		}
	}
	n, err := app.store.ClearHandoffs(ctx, ids)
	if err != nil {
		fmt.Fprintf(stderr, "scan-clear: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "cleared %d handoff(s); those targets are candidates again\n", n)
	return 0
}

// scanHandoffCmd hands a program/target selection to the scanner, or the next
// global FIFO batch when no selection was supplied. Validation and execution
// share the page's ScanSelection and RunWith path: selection cannot widen into
// a different program, and an explicitly empty flag is never a global request.
func scanHandoffCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan-handoff", flag.ContinueOnError)
	program := fs.String("program", "", "only this platform/handle; can be combined with --targets")
	targets := fs.String("targets", "", "comma-separated targets to send (default: the next batch)")
	pos, code, ok := parseFlags(fs, args, stderr)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		fmt.Fprintf(stderr, "scan-handoff: unexpected arguments: %v\n", pos)
		return 2
	}
	programSet, targetsSet := false, false
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "program":
			programSet = true
		case "targets":
			targetsSet = true
		}
	})
	selection := store.ScanSelection{Program: *program}
	if programSet && *program == "" {
		fmt.Fprintln(stderr, "scan-handoff: --program must be platform/handle, not empty")
		return 2
	}
	if targetsSet {
		for _, target := range strings.Split(*targets, ",") {
			// Keep empty entries so the shared validator rejects them. Dropping
			// them used to turn --targets '' into permission for the global batch.
			selection.Targets = append(selection.Targets, strings.TrimSpace(target))
		}
	}
	if err := selection.Validate(); err != nil {
		fmt.Fprintf(stderr, "scan-handoff: %v\n", err)
		return 2
	}
	ctx, stop := signalContext()
	defer stop()
	app, ok := openApp(ctx, stderr, false)
	if !ok {
		return 1
	}
	defer app.close()

	runtimeCfg, _ := resolveOnePasswordForCLI(ctx, app.cfg, app.log)
	if runtimeCfg.ScanURL == "" || runtimeCfg.ScanKey.Reveal() == "" {
		fmt.Fprintln(stderr, "scan-handoff: no scanner configured; set it in Settings > Accounts > Scan handoff")
		return 1
	}
	client := &scopesentry.Client{BaseURL: runtimeCfg.ScanURL, Key: runtimeCfg.ScanKey.Reveal()}
	opt := scanhandoff.Options{Program: selection.Program, Targets: selection.Targets}
	// The page's button attaches the decision model's second opinion; the
	// command did not, so a batch the model would have blocked went out
	// anyway. Same question either way: it is a batch that can take the
	// scanner's host down.
	if runtimeCfg.JevKey.Reveal() != "" {
		opt.Opinion = scanhandoff.NewJevOpinion(&jev.Client{
			BaseURL: runtimeCfg.JevURL, Key: runtimeCfg.JevKey.Reveal(), Model: runtimeCfg.JevModel,
			Proxy: runtimeCfg.JevProxy, Provider: runtimeCfg.JevProvider,
			AccountID: runtimeCfg.JevAccountID, WorkspaceID: runtimeCfg.JevWorkspaceID,
		})
	}
	// The operator ran this command and named the targets: that is the
	// "someone should look" a confirm_first verdict asks for.
	opt.ConfirmedBy = "scan-handoff command"
	sum, err := scanhandoff.RunWith(ctx, app.store, client, true, opt)
	if err != nil {
		fmt.Fprintf(stderr, "scan-handoff: %v\n", err)
		if sum.Tasks > 0 {
			fmt.Fprintf(stdout, "created %d task(s) before stopping\n", sum.Tasks)
		}
		return 1
	}
	fmt.Fprintf(stdout, "created %d scan task(s) on node %s\n", sum.Tasks, sum.Node)
	return 0
}
