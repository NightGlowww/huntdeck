package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/humanize"

	"github.com/mdpsec/huntdeck/internal/config"
	"github.com/mdpsec/huntdeck/internal/jev"
	"github.com/mdpsec/huntdeck/internal/notify"
	"github.com/mdpsec/huntdeck/internal/onepassword"
	"github.com/mdpsec/huntdeck/internal/overrides"
	"github.com/mdpsec/huntdeck/internal/scanhandoff"
	"github.com/mdpsec/huntdeck/internal/scopesentry"

	"github.com/mdpsec/huntdeck/internal/db"
	"github.com/mdpsec/huntdeck/internal/platform/bugcrowd"
	"github.com/mdpsec/huntdeck/internal/store"
)

// doctorCmd looks the data directory over and says what needs attention: it is
// the check to run first when something is off, before reading logs.
func doctorCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	data := fs.String("data", "", "data directory (default $HUNTDECK_DATA_DIR, else ./data)")
	short := fs.Bool("short", false, "only what is wrong: for a cron job that should speak up when something is")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	dir := *data
	if dir == "" {
		dir = os.Getenv("HUNTDECK_DATA_DIR")
	}
	if dir == "" {
		dir = "data"
	}
	fmt.Fprintf(stdout, "huntdeck doctor: %s\n\n", dir)

	fails := 0
	ok := func(format string, a ...any) {
		if *short {
			return
		}
		fmt.Fprintf(stdout, "  ok    "+format+"\n", a...)
	}
	_ = short
	warnings := 0
	warn := func(format string, a ...any) {
		warnings++
		fmt.Fprintf(stdout, "  warn  "+format+"\n", a...)
	}
	bad := func(format string, a ...any) {
		fails++
		fmt.Fprintf(stdout, "  FAIL  "+format+"\n", a...)
	}

	// The directory itself: present, writable, and not world-readable.
	//nolint:gosec // the directory is the operator's --data or the environment's
	info, err := os.Stat(dir)
	switch {
	case os.IsNotExist(err):
		bad("there is no %s (HUNTDECK_DATA_DIR)", dir)
	case err != nil:
		bad("stat %s: %v", dir, err)
	default:
		if !info.IsDir() {
			bad("%s is not a directory", dir)
			break
		}
		if dir != os.TempDir() && info.Mode().Perm()&0o007 != 0 {
			warn("%s is readable by others (%s)", dir, info.Mode().Perm())
		}
		if tmp, err := os.CreateTemp(dir, ".doctor-*"); err != nil {
			bad("%s is not writable: %v", dir, err)
		} else {
			_ = tmp.Close()
			//nolint:gosec // the file was just created by this check, in the data directory
			_ = os.Remove(tmp.Name())
			ok("%s is writable", dir)
		}
	}

	dbPath := filepath.Join(dir, "huntdeck.db")
	if cfg, err := loadReadOnlyConfig(context.Background(), dir); err != nil {
		warn("application configuration is unavailable; connection checks were not run")
	} else {
		doctorOnePassword(context.Background(), dbPath, cfg, ok, warn)
		runtimeCfg, opErrs := resolveOnePasswordForCLI(context.Background(), cfg, nil)
		if opErrs[config.GroupNetwork] != "" {
			warn("proxy: 1Password reference failed (%s); skipping direct dial", opErrs[config.GroupNetwork])
		} else {
			doctorProxy(context.Background(), runtimeCfg.Proxy, ok, bad)
		}
		doctorAI(context.Background(), dbPath, runtimeCfg, ok, warn)
	}

	// The database: presence, schema version against this binary's migrations.
	//nolint:gosec // the path is the operator's data directory plus a constant name
	if _, err := os.Stat(dbPath); os.IsNotExist(err) {
		warn("no huntdeck.db yet: the next start creates and migrates one")
	} else if err == nil {
		doctorDatabase(context.Background(), dbPath, ok, warn, bad)
		// Freshness: the database can be sound and the instance still asleep.
		doctorFreshness(context.Background(), dbPath, ok, warn, bad)
	} else {
		bad("stat the database: %v", err)
	}

	// The key that decrypts credentials saved in Settings.
	keyPath := filepath.Join(dir, "secret.key")
	//nolint:gosec // the data directory's own key file
	if info, err := os.Stat(keyPath); err == nil {
		if info.Mode().Perm()&0o077 != 0 {
			warn("secret.key is readable by others (%s); chmod 600 it", info.Mode().Perm())
		} else {
			ok("secret.key is present and private")
		}
	} else {
		warn("no secret.key: credentials saved in Settings (if any) won't decrypt")
	}

	// Platform logins kept between restarts.
	if entries, err := os.ReadDir(filepath.Join(dir, "sessions")); err == nil {
		ok("sessions for %d platform(s)", countSessionPlatforms(entries))
	} else {
		ok("no platform sessions yet")
	}

	// Backups: the pre-migration copies the app takes, and the archives a
	// schedule writes, which are only worth having if they are fresh.
	backupDir := filepath.Join(dir, "backups")
	if entries, err := os.ReadDir(backupDir); err == nil {
		var migrations, archives []string
		var newestMigration, newestArchive time.Time
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			fi, err := e.Info()
			if err != nil {
				continue
			}
			switch {
			case strings.HasSuffix(e.Name(), ".db"):
				migrations = append(migrations, e.Name())
				if fi.ModTime().After(newestMigration) {
					newestMigration = fi.ModTime()
				}
			case strings.HasPrefix(e.Name(), "huntdeck-backup-") && strings.HasSuffix(e.Name(), ".tar.gz"):
				archives = append(archives, e.Name())
				if fi.ModTime().After(newestArchive) {
					newestArchive = fi.ModTime()
				}
			}
		}
		sort.Strings(migrations)
		if len(migrations) == 0 {
			ok("no pre-migration backups yet")
		} else {
			ok("%d pre-migration backup(s), newest %s", len(migrations), newestMigration.UTC().Format(time.RFC3339))
		}
		switch {
		case len(archives) == 0:
			warn("no scheduled backups: see docs/deploy.md, Automatic backups")
		case time.Since(newestArchive) > 48*time.Hour:
			warn("the newest backup archive is %s old (%d kept): is the schedule running?",
				humanBytes(int64(time.Since(newestArchive)/time.Hour)), len(archives))
		default:
			ok("%d backup archive(s), newest %s ago", len(archives), humanDuration(time.Since(newestArchive)))
		}
	}

	// Free space: a full volume is the failure that looks like everything else.
	if free, total, err := diskFree(dir); err == nil {
		pct := float64(free) / float64(total) * 100
		switch {
		case free < 256<<20:
			bad("only %s free of %s (%.0f%%)", humanBytes(free), humanBytes(total), pct)
		case free < 2<<30:
			warn("%s free of %s (%.0f%%)", humanBytes(free), humanBytes(total), pct)
		default:
			ok("%s free of %s (%.0f%%)", humanBytes(free), humanBytes(total), pct)
		}
	}

	fmt.Fprintln(stdout)
	if fails > 0 {
		fmt.Fprintf(stdout, "%d check(s) failed\n", fails)
		return 1
	}
	// "No problems found" next to a page of warnings reads as a lie: say which
	// it is, so the last line agrees with the ones above it.
	if warnings > 0 {
		fmt.Fprintf(stdout, "no failures, %d warning(s)\n", warnings)
	} else {
		fmt.Fprintln(stdout, "no problems found")
	}
	return 0
}

// countSessionPlatforms counts distinct platform names in sessions/, collapsing
// <platform>.json, <platform>-account, <platform>-login.json, and <platform>-token
// into one platform entry.
func countSessionPlatforms(entries []os.DirEntry) int {
	seen := make(map[string]struct{}, len(entries))
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		for _, suffix := range []string{"-login.json", "-account", "-token", ".json"} {
			if base, ok := strings.CutSuffix(name, suffix); ok {
				name = base
				break
			}
		}
		if name != "" {
			seen[name] = struct{}{}
		}
	}
	return len(seen)
}

// doctorDatabase reports the schema version against this binary's migrations.
func doctorDatabase(ctx context.Context, path string, ok, warn, bad func(string, ...any)) {
	d, err := db.Open(ctx, path)
	if err != nil {
		bad("open the database: %v", err)
		return
	}
	defer func() { _ = d.Close() }()
	migs, err := db.Migrations()
	if err != nil {
		bad("read the migrations: %v", err)
		return
	}
	have, err := schemaVersion(ctx, d)
	if err != nil {
		if strings.Contains(err.Error(), "no such table") {
			warn("the database has no schema yet: the next start migrates it")
			return
		}
		bad("read the schema version: %v", err)
		return
	}
	switch {
	case have == int64(len(migs)):
		ok("database schema v%d, up to date", have)
	case have < int64(len(migs)):
		warn("database schema v%d, this binary has v%d: the next start migrates it", have, len(migs))
	default:
		bad("database schema v%d is newer than this binary (v%d): use a newer HuntDeck", have, len(migs))
	}

	// Integrity: a corrupt page is invisible until a query trips over it, and
	// the whole point of this command is to be the first thing run.
	var integrity string
	if err := d.R.QueryRowContext(ctx, "PRAGMA quick_check(1)").Scan(&integrity); err != nil {
		bad("integrity check did not run: %v", err)
	} else if integrity != "ok" {
		bad("SQLite integrity check: %s", integrity)
	} else {
		ok("SQLite integrity check passed")
	}
	// Foreign keys are only enforced when a connection asks; the check reports
	// rows that would not pass, whatever this connection does.
	var violations int
	if rows, err := d.R.QueryContext(ctx, "SELECT COUNT(*) FROM pragma_foreign_key_check"); err != nil {
		warn("foreign keys check did not run: %v", err)
	} else {
		if rows.Next() {
			_ = rows.Scan(&violations)
		}
		_ = rows.Close()
		if violations > 0 {
			bad("%d row(s) point at missing parents (foreign key violations)", violations)
		} else {
			ok("no foreign key violations")
		}
	}
	// Space: deleted rows never give their space back on their own, and a full
	// volume looks like every other failure.
	var pages, freePages, pageSize int64
	_ = d.R.QueryRowContext(ctx, "PRAGMA page_count").Scan(&pages)
	_ = d.R.QueryRowContext(ctx, "PRAGMA freelist_count").Scan(&freePages)
	_ = d.R.QueryRowContext(ctx, "PRAGMA page_size").Scan(&pageSize)
	if pages > 0 && pageSize > 0 {
		used := (pages - freePages) * pageSize
		wasted := freePages * pageSize
		if wasted > 256<<20 {
			warn("%s of the file is free space inside it: a VACUUM would return it", humanBytes(wasted))
		} else {
			ok("%s used, %s free space inside the file", humanBytes(used), humanBytes(wasted))
		}
	}
	// A WAL left beside a restored database belongs to the file that was
	// replaced: SQLite would try to recover it into the new one.
	if info, err := os.Stat(path + "-wal"); err == nil && time.Since(info.ModTime()) > 24*time.Hour {
		warn("a stale %s-wal from %s sits beside the database: remove it if no HuntDeck is running", filepath.Base(path), info.ModTime().Format(time.DateOnly))
	}
	if err := d.R.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(new(string)); err != nil {
		warn("journal mode: %v", err)
	}
	var busy int
	if err := d.R.QueryRowContext(ctx, "SELECT COUNT(*) FROM sqlite_master").Scan(&busy); err == nil && busy == 0 {
		warn("the database is empty")
	}
}

// humanBytes is a size as a person reads it.
func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for v := n / unit; v >= unit; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

// humanDuration is an age as a person reads it: "3h", "27m", "4d".
func humanDuration(d time.Duration) string {
	switch {
	case d >= 48*time.Hour:
		return fmt.Sprintf("%.0fd", d.Hours()/24)
	case d >= time.Hour:
		return fmt.Sprintf("%.0fh", d.Hours())
	case d >= time.Minute:
		return fmt.Sprintf("%.0fm", d.Minutes())
	default:
		return fmt.Sprintf("%.0fs", d.Seconds())
	}
}

// doctorFreshness says how current the instance is: when each platform was last
// read, when the queue was last rebuilt, and how many targets it holds. A
// sound database with a week-old poll is the failure this catches.
func doctorFreshness(ctx context.Context, path string, ok, warn, bad func(string, ...any)) {
	d, err := db.Open(ctx, path)
	if err != nil {
		return // doctorDatabase already reported the open failure
	}
	defer func() { _ = d.Close() }()
	s := store.New(d, time.Now)
	// The decision model is a dependency now: a scan handoff asks it, and so do
	// the policy and triage commands. When it is unreachable those features
	// degrade quietly, so the doctor says which it is.
	// Resolve any op:// references once so checks see live keys and proxies.
	var resolvedCfg *config.Config
	var resolvedProxyErr string
	if rawCfg, cerr := overrides.New(s, filepath.Dir(path), config.OSSource).Config(ctx); cerr == nil {
		rc, opErrs := resolveOnePasswordForCLI(ctx, rawCfg, nil)
		resolvedCfg = &rc
		resolvedProxyErr = opErrs[config.GroupNetwork]
	}
	checkDecisionModel(ctx, s, filepath.Dir(path), resolvedCfg, ok, warn)
	checkScanner(ctx, s, filepath.Dir(path), resolvedCfg, ok, warn)
	checkProxy(ctx, s, filepath.Dir(path), resolvedCfg, resolvedProxyErr, ok, warn)
	checkWebLogins(ctx, s, filepath.Dir(path), ok, warn)
	checkPolls(ctx, s, ok, warn)
	checkScanHandoff(ctx, s, ok, warn)
	// One request, only when a Bugcrowd session exists to read the page with.
	checkBugcrowdCaps(ctx, s, filepath.Dir(path), ok, warn)
	checkNotifications(ctx, s, ok, warn)

	if checked, err := s.PlatformsChecked(ctx); err == nil && len(checked) > 0 {
		newest, oldest := time.Time{}, time.Time{}
		oldestPlatform := ""
		for _, c := range checked {
			if c.At.IsZero() {
				continue
			}
			if newest.IsZero() || c.At.After(newest) {
				newest = c.At
			}
			if oldest.IsZero() || c.At.Before(oldest) {
				oldest = c.At
				oldestPlatform = c.Platform
			}
		}
		if !oldest.IsZero() {
			switch age := time.Since(oldest); {
			case age > 24*time.Hour:
				warn("the oldest platform was read %s ago (%s): are polls running?", humanDuration(age), oldestPlatform)
			case age > 6*time.Hour:
				warn("the oldest platform was read %s ago (%s)", humanDuration(age), oldestPlatform)
			default:
				ok("every platform read within %s", humanDuration(time.Since(newest)))
			}
		}
	}
	doctorRankings(ctx, s, ok, warn)
}

// doctorProxy checks that the application's configured proxy is reachable. It
// applies to every platform request, so one dead proxy stops all polling, and
// the failure only showed up as a wall of "giving up after 5 attempts" in the
// poll history. One dial here says it in a line.
func doctorProxy(ctx context.Context, u *url.URL, ok, bad func(string, ...any)) {
	if u == nil {
		return
	}
	host := u.Host
	if u.Port() == "" {
		host = net.JoinHostPort(u.Hostname(), "80")
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", host)
	if err != nil {
		bad("configured proxy %s is not reachable (%v): every platform request goes through it", host, err)
		return
	}
	_ = conn.Close()
	ok("proxy %s is reachable", host)
}

// doctorOnePassword verifies connectivity to the configured 1Password Service
// Account or Connect server and validates every op:// reference in app_settings
// and notify_channels without echoing tokens or secrets.
func doctorOnePassword(ctx context.Context, dbPath string, cfg config.Config, ok, warn func(string, ...any)) {
	if !cfg.OnePassword.Enabled() {
		return
	}
	opCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	client, err := newOnePasswordClient(opCtx, cfg.OnePassword)
	if err != nil {
		warn("1Password unreachable: %s", redactOnePasswordErr(err, cfg.OnePassword))
		return
	}
	defer func() { _ = client.Close() }()
	vaults, err := client.ListVaults(opCtx)
	if err != nil {
		warn("1Password unreachable: %s", redactOnePasswordErr(err, cfg.OnePassword))
		return
	}
	ok("1Password connected (%d vaults)", len(vaults))

	refs := collectConfigOnePasswordRefs(cfg)
	if d, derr := db.OpenReadOnly(opCtx, dbPath); derr == nil {
		st := store.New(d, time.Now)
		if chans, cerr := st.NotifyChannels(opCtx); cerr == nil {
			for _, ch := range chans {
				if ch.ConfigUnreadable {
					continue
				}
				for _, nr := range notify.ParseConfig(ch.Config).OnePasswordRefs(ch.Kind) {
					refs = append(refs, opNamedRef{
						group: "notify/" + ch.Name,
						field: nr.Field,
						ref:   nr.Ref,
					})
				}
			}
		}
		_ = d.Close()
	}
	if len(refs) == 0 {
		return
	}
	all := make([]string, len(refs))
	for i, r := range refs {
		all[i] = r.ref
	}
	vals, errs := onepassword.ResolveAll(opCtx, client, all)
	passed := 0
	for _, r := range refs {
		if rerr, failed := errs[r.ref]; failed {
			warn("1Password reference %s.%s failed: %s", r.group, r.field, redactOnePasswordErr(rerr, cfg.OnePassword, r.ref))
			continue
		}
		if _, exists := vals[r.ref]; !exists {
			warn("1Password reference %s.%s failed: empty response", r.group, r.field)
			continue
		}
		passed++
	}
	if passed == len(refs) {
		ok("1Password references verified (%d/%d)", passed, len(refs))
	} else {
		warn("1Password references verified (%d/%d)", passed, len(refs))
	}
}

// doctorAI says whether the optional model is set up and how many readings it has
// left behind. Silence would be worse: with no endpoint the program pages quietly
// show only the rules quoted from the policy.
func doctorAI(ctx context.Context, path string, cfg config.Config, ok, _ func(string, ...any)) {
	if cfg.AIBaseURL == "" || cfg.AIModel == "" {
		// Optional, so not a warning: every page works without it.
		ok("ai policy extraction: off (configure it in Integrations > AI policy extraction)")
		return
	}
	d, err := db.OpenReadOnly(ctx, path)
	if err != nil {
		return
	}
	defer func() { _ = d.Close() }()
	n, err := store.New(d, nil).CountAIRules(ctx)
	if err != nil {
		return
	}
	ok("ai policy extraction: on (%s), %d cached reading(s)", cfg.AIModel, n)
}

// checkDecisionModel reports whether the decision model is configured and, when
// it is, whether it answers through whatever proxy it was given. It costs one
// small call with a short timeout: a doctor that hangs is worse than one that
// says "not checked".
func checkDecisionModel(ctx context.Context, s *store.Store, dir string, resolved *config.Config, ok, warn func(string, ...any)) {
	var cfg config.Config
	if resolved != nil {
		cfg = *resolved
	} else {
		// The key may live in Settings rather than the environment: load the same
		// way the server does, or the doctor would report "not configured" on an
		// instance that is configured.
		var err error
		cfg, err = overrides.New(s, dir, config.OSSource).Config(ctx)
		if err != nil {
			warn("decision model: the configuration could not be read (%v)", err)
			return
		}
	}
	if cfg.JevKey.Reveal() == "" {
		ok("decision model: not configured (scan handoffs and the policy check run on their own checks)")
		return
	}
	// Timeout, not HTTP: a client supplied in HTTP carries its own transport and
	// would drop the proxy this deployment needs (measured: 451 direct, 403
	// through it).
	client := &jev.Client{BaseURL: cfg.JevURL, Key: cfg.JevKey.Reveal(), Model: cfg.JevModel, Proxy: cfg.JevProxy, Provider: cfg.JevProvider, AccountID: cfg.JevAccountID, WorkspaceID: cfg.JevWorkspaceID,
		Timeout: 6 * time.Second}
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	p, model, err := client.Probability(ctx, map[string]any{"probe": "a health check"}, "Is this a health check?")
	_ = p
	if err != nil {
		warn("decision model: %s does not answer (%v)", cfg.JevURL, err)
		return
	}
	ok("decision model: %s (%s) answered as %s in %s", cfg.JevProvider, cfg.JevURL, model, humanDuration(time.Since(start)))
}

// checkScanner reports whether the scan handoff can actually reach ScopeSentry,
// and how loaded its nodes are.
//
// It exists because the doctor said "no problems found" while the scanner key was
// disabled on the other side: every handoff answered 403, the page showed a red
// line, and the diagnostic tool reported a healthy instance. A dependency that
// can be switched off remotely belongs in the doctor.
func checkScanner(ctx context.Context, s *store.Store, dir string, resolved *config.Config, ok, warn func(string, ...any)) {
	var cfg config.Config
	if resolved != nil {
		cfg = *resolved
	} else {
		var err error
		cfg, err = overrides.New(s, dir, config.OSSource).Config(ctx)
		if err != nil {
			warn("scanner: the configuration could not be read (%v)", err)
			return
		}
	}
	if cfg.ScanKey.Reveal() == "" || cfg.ScanURL == "" {
		ok("scanner: not configured (no handoff is offered)")
		return
	}
	client := &scopesentry.Client{BaseURL: cfg.ScanURL, Key: cfg.ScanKey.Reveal()}
	probe, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	nodes, err := client.Nodes(probe)
	if err != nil {
		// The scanner's own words, verbatim: "API key is disabled" is the one
		// that matters and it is not a transport failure.
		warn("scanner: %s does not answer (%v)", cfg.ScanURL, err)
		return
	}
	if len(nodes) == 0 {
		warn("scanner: reachable but no node is registered: a handoff would have nowhere to go")
		return
	}
	maxQueue := scanhandoff.MaxQueuePerNode
	if scanCfg, serr := s.ScanConfigRow(ctx); serr == nil {
		maxQueue = scanhandoff.EffectiveMaxQueue(scanCfg.MaxQueue)
	}
	online, ready, queued := 0, 0, 0
	for _, n := range nodes {
		if !n.Online() {
			continue
		}
		online++
		queued += n.QueueLen
		if scanhandoff.NodeHealthy(n, maxQueue) {
			ready++
		}
		if n.Stalled {
			warn("scanner: node %s reports stalled: restart or check it before handing off work", n.Name)
		} else if n.ContainerMem >= 90 && n.RunningCount() >= 1 {
			warn("scanner: node %s container memory is at %.0f%% while running %d task(s): a handoff would be skipped", n.Name, n.ContainerMem, n.RunningCount())
		}
	}
	// The other refusal: the scanner host is short of memory and the handoff
	// stops before creating anything. The page shows this; the CLI did not.
	if pct, known, err := (&scopesentry.Client{BaseURL: cfg.ScanURL, Key: cfg.ScanKey.Reveal()}).MemAvailablePercent(ctx); err == nil && known {
		if pct < scanhandoff.MinFreePercent {
			warn("scanner: its host has %.0f%% memory free, below the %.0f%% floor: a handoff would be refused", pct, scanhandoff.MinFreePercent)
		} else {
			ok("scanner: its host has %.0f%% memory free (the floor is %.0f%%)", pct, scanhandoff.MinFreePercent)
		}
	}
	switch {
	case online == 0:
		warn("scanner: %d node(s), none online: a handoff would wait", len(nodes))
	case ready == 0:
		warn("scanner: all %d online node(s) are busy, stalled, or at their queue limit of %d (their queues hold %d task(s)): a handoff would be refused", online, maxQueue, queued)
	default:
		ok("scanner: %d of %d node(s) online, their queues hold %d task(s), %d node(s) with room (cap %d)",
			online, len(nodes), queued, ready, maxQueue)
	}
}

// checkProxy reports whether the proxy this install is configured to use actually
// carries traffic, and where it comes out.
//
// It earns its line: every platform failing at once looks like six broken
// integrations, and the cause has been one dead proxy, one empty variable and one
// node that answered later. Without this, the doctor said "no problems found"
// while nothing could reach anything.
func checkProxy(ctx context.Context, s *store.Store, dir string, resolved *config.Config, proxyOPErr string, ok, warn func(string, ...any)) {
	if proxyOPErr != "" {
		warn("proxy: 1Password reference failed (%s)", proxyOPErr)
		return
	}
	var cfg config.Config
	if resolved != nil {
		cfg = *resolved
	} else {
		var err error
		cfg, err = overrides.New(s, dir, config.OSSource).Config(ctx)
		if err != nil {
			warn("proxy: the configuration could not be read (%v)", err)
			return
		}
	}
	if cfg.Proxy == nil {
		ok("proxy: direct (no HUNTDECK_PROXY set)")
		return
	}
	if cfg.Proxy.Host == unresolvedProxyHost {
		warn("proxy: 1Password reference did not resolve; traffic fails closed")
		return
	}
	// A request through the proxy, and one to a platform: the first says the
	// proxy answers, the second says the routing that matters works.
	client := &http.Client{
		Timeout:   12 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(cfg.Proxy)},
	}
	start := time.Now()
	res, err := proxyGet(ctx, client, "https://api.ipify.org")
	if err != nil {
		warn("proxy: %s does not carry traffic (%v)", cfg.Proxy.Host, err)
		return
	}
	body, _ := io.ReadAll(io.LimitReader(res.Body, 64))
	_ = res.Body.Close()
	exit := strings.TrimSpace(string(body))
	took := time.Since(start).Round(time.Millisecond)
	if res.StatusCode != http.StatusOK || exit == "" {
		warn("proxy: %s answered %d for the exit-address probe", cfg.Proxy.Host, res.StatusCode)
		return
	}
	plat, err := proxyGet(ctx, client, "https://app.intigriti.com/")
	if err != nil {
		warn("proxy: exit %s works, but a platform request failed (%v): check the routing rules", exit, err)
		return
	}
	_ = plat.Body.Close()
	ok("proxy: %s → %s in %s · app.intigriti.com %d (the rules send it through the same proxy)",
		cfg.Proxy.Host, exit, took, plat.StatusCode)
}

// proxyGet is one GET with the caller's context attached: a doctor that cannot be
// interrupted hangs on a proxy that accepts a connection and never answers.
func proxyGet(ctx context.Context, c *http.Client, url string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	return c.Do(req)
}

// checkWebLogins reads what the last sign-in attempt left behind, per platform.
//
// It exists because a stale or empty session is the quietest failure here: the
// API token keeps working, the polls keep running, and only the figures that need
// a website login go missing - the reputation, the invitations, the statistics.
// Hours have gone into diagnosing exactly that from a red line on the accounts
// page, so the doctor says it in one place: is there a session, and if the last
// attempt failed, when will the next one be.

func checkWebLogins(ctx context.Context, s *store.Store, dir string, ok, warn func(string, ...any)) {
	sess := filepath.Join(dir, "sessions")
	cfg, cfgErr := overrides.New(s, dir, config.OSSource).Config(ctx)
	// Every configured login is reported, whether or not it has a record: a
	// platform whose attempt left no file is a login nobody has tried yet, not a
	// platform without a login. The files are the history, not the list.
	type login struct {
		platform string
		email    string
	}
	var all []login
	if cfgErr == nil {
		all = []login{
			{"hackerone", cfg.HackerOne.Email},
			{"bugcrowd", cfg.Bugcrowd.Email},
			{"intigriti", cfg.Intigriti.Email},
			{"yeswehack", cfg.YesWeHack.Email},
			{"vulbox", cfg.VulBox.Account},
			{"gobugfree", cfg.GObugfree.Email},
			{"inspectiv", cfg.Inspectiv.Email},
			{"cyberbay", cfg.CyberBay.Email},
		}
	}
	reported := 0
	for _, l := range all {
		if l.email == "" {
			continue
		}
		reported++
		syncNote := ""
		if websync, saved, werr := s.WebSync(ctx, l.platform); werr == nil && saved && !websync.Enabled {
			syncNote = " · the browser sync is off in Settings, so this login is not used"
		}
		raw, err := os.ReadFile(filepath.Join(sess, l.platform+"-login.json"))
		if err != nil {
			ok("web login %s: configured, no attempt recorded yet%s", l.platform, syncNote)
			continue
		}
		var st struct {
			LastFailure time.Time `json:"last_failure"`
			Error       string    `json:"error"`
			LastBrowser time.Time `json:"last_browser_login"`
			LastRenewal time.Time `json:"last_renewal"`
		}
		_ = json.Unmarshal(raw, &st)
		if st.Error == "" || st.LastBrowser.After(st.LastFailure) || st.LastRenewal.After(st.LastFailure) {
			ok("web login %s: no failure recorded%s", l.platform, syncNote)
			continue
		}
		size := int64(0)
		if info, serr := os.Stat(filepath.Join(sess, l.platform+".json")); serr == nil {
			size = info.Size()
		}
		if size < 100 {
			if info, serr := os.Stat(filepath.Join(sess, l.platform+"-token")); serr == nil && info.Size() > size {
				size = info.Size()
			}
		}
		when := "earlier"
		if !st.LastFailure.IsZero() {
			when = humanDuration(time.Since(st.LastFailure)) + " ago"
		}
		if size < 100 {
			warn("web login %s: no saved session (%d bytes): the next poll will try to sign in, last failure %s: %s%s",
				l.platform, size, when, firstLine(st.Error), syncNote)
			continue
		}
		warn("web login %s: last attempt failed %s: %s%s", l.platform, when, firstLine(st.Error), syncNote)
	}
	if reported == 0 {
		ok("web logins: none configured (every platform polls with its API token alone)")
	}
}

// firstLine keeps a doctor line one line: the errors here can carry a page of text.
func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i > 0 {
		return s[:i]
	}
	if len(s) > 200 {
		return s[:200]
	}
	return s
}

// pollStalledAfter is how long a running poll may go without a heartbeat before
// the doctor calls it stuck. The sampler touches the row every five seconds.
const pollStalledAfter = 3 * time.Minute

// checkPolls reports what is polling right now, and whether it is alive.
//
// A running row's counters are written when it finishes, so they say nothing
// while it runs - and a record with no heartbeat at all is indistinguishable
// from a hung one. The heartbeat column settles it: a poll with no activity for
// minutes is stuck, one that touched the row seconds ago is working.
func checkPolls(ctx context.Context, s *store.Store, ok, warn func(string, ...any)) {
	runs, err := s.RunningRuns(ctx)
	if err != nil {
		return
	}
	if len(runs) == 0 {
		ok("polls: none running")
		return
	}
	now := time.Now()
	for _, r := range runs {
		since := now.Sub(r.StartedAt)
		last := r.StartedAt
		// A heartbeat that did not parse reads as the zero time, and "no activity
		// for 106752d" is worse than saying nothing: fall back to when it started.
		if r.LastActivity != nil && !r.LastActivity.IsZero() {
			last = *r.LastActivity
		}
		idle := now.Sub(last)
		if idle >= pollStalledAfter {
			warn("poll %s %s: no activity for %s (running %s): it may be stuck, and holds the platform until it is",
				r.Platform, r.Mode, humanDuration(idle), humanDuration(since))
			continue
		}
		ok("poll %s %s: running %s, last activity %s ago", r.Platform, r.Mode, humanDuration(since), humanDuration(idle))
	}
}

// checkNotifications reports whether the channels that are configured are
// actually delivering.
//
// They are the one dependency whose failure is silent by design: a webhook that
// 404s, a bot token that expired and a quiet week all look the same from the
// outside - no message arrives. The outbox knows the difference, and nobody
// reads the outbox.

func checkNotifications(ctx context.Context, s *store.Store, ok, warn func(string, ...any)) {
	channels, err := s.NotifyChannels(ctx)
	if err != nil || len(channels) == 0 {
		ok("notifications: none configured")
		return
	}
	enabled, queued, pending := 0, 0, 0
	var failing []string
	for _, c := range channels {
		if !c.Enabled {
			continue
		}
		enabled++
		queued += c.Queued
		pending += c.Pending
		if c.LastError != "" && c.LastFailedAt != nil {
			failing = append(failing, c.Name+": "+firstLine(c.LastError))
		}
	}
	if enabled == 0 {
		ok("notifications: %d channel(s), all switched off", len(channels))
		return
	}
	// An error with nothing waiting is history; an error with messages queued is a
	// delivery failing right now.
	switch {
	case len(failing) > 0 && queued > 0:
		warn("notifications: %d of %d channel(s) failing with %d message(s) waiting: %s",
			len(failing), enabled, queued, strings.Join(failing, "; "))
	case len(failing) > 0:
		ok("notifications: %d channel(s), %d event(s) waiting for a digest; last error: %s",
			enabled, pending, strings.Join(failing, "; "))
	default:
		ok("notifications: %d channel(s), nothing waiting", enabled)
	}
}

// checkBugcrowdCaps reports what the account may still submit.
//
// It is the one number a hunter acts on before writing a report, and it lives on
// a page nobody opens until the submission fails: six a week, lifted above a 50
// percent acceptance rate. Costs one request, only when the platform is set up
// with a session to read it.
func checkBugcrowdCaps(ctx context.Context, s *store.Store, dir string, ok, warn func(string, ...any)) {
	cfg, err := overrides.New(s, dir, config.OSSource).Config(ctx)
	if err != nil || cfg.Bugcrowd.Email == "" {
		return // not set up: nothing to read, and nothing to say
	}
	handles, err := s.OpenHandles(ctx, "bugcrowd", 5)
	if err != nil || len(handles) == 0 {
		return
	}
	// A page on bugcrowd.com, so it gets its own budget: a doctor that hangs on
	// somebody else site is worse than one that says it could not read it.
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var caps bugcrowd.SubmissionCaps
	var lastErr error
	for _, h := range handles {
		caps, lastErr = bugcrowdCaps(ctx, cfg, slog.New(slog.DiscardHandler), h)
		if lastErr == nil || ctx.Err() != nil {
			break
		}
	}
	if lastErr != nil {
		warn("bugcrowd submissions: %v", lastErr)
		return
	}
	line := fmt.Sprintf("bugcrowd submissions: %d of %d left this week, acceptance %.0f%% (the cap lifts above %.0f%%)",
		caps.WeeklyRemaining, caps.WeeklyCap, caps.AcceptanceRate, caps.Threshold)
	switch {
	case caps.AtCap || caps.WeeklyRemaining <= 0:
		warn("%s: at the cap until the window moves", line)
	case caps.WeeklyRemaining <= 1:
		warn("%s: one left", line)
	default:
		ok("%s", line)
	}
}

// checkScanHandoff says whether the scanner is being fed. A backlog that has not
// moved for hours is invisible in a log - the ticker runs, finds the scanner
// full, and says nothing - so the doctor asks the same question the page does.
func checkScanHandoff(ctx context.Context, s *store.Store, ok, warn func(string, ...any)) {
	if s == nil {
		return
	}
	cfg, err := s.ScanConfigRow(ctx)
	if err != nil || !cfg.Enabled || cfg.TemplateID == "" {
		return // off: nothing to report
	}
	n, last, err := s.ScanHandoffCount(ctx)
	if err != nil {
		return
	}
	if n == 0 {
		ok("scan handoff: nothing handed over yet")
		return
	}
	waiting, err := s.ScanCandidates(ctx, cfg.Kinds, 1)
	if err != nil {
		return
	}
	stalled := scanhandoff.StalledFor(last, s.Now(), len(waiting))
	switch {
	case stalled > 0:
		warn("scan handoff: nothing handed over for %s while targets wait: the scanner is full, or its last attempt was refused", humanize.Duration(stalled))
	case len(waiting) > 0:
		ok("scan handoff: %d target(s) handed over, newest %s ago", n, humanize.Duration(s.Now().Sub(last)))
	default:
		ok("scan handoff: %d target(s) handed over, nothing waiting", n)
	}
}
