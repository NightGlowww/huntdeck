package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/mdpsec/huntdeck/internal/ai"
	"github.com/mdpsec/huntdeck/internal/browser"
	"github.com/mdpsec/huntdeck/internal/config"
	"github.com/mdpsec/huntdeck/internal/db"
	"github.com/mdpsec/huntdeck/internal/fx"
	"github.com/mdpsec/huntdeck/internal/httpclient"
	"github.com/mdpsec/huntdeck/internal/huntmail"
	"github.com/mdpsec/huntdeck/internal/huntmail/setup"
	"github.com/mdpsec/huntdeck/internal/huntscore"
	"github.com/mdpsec/huntdeck/internal/logging"
	"github.com/mdpsec/huntdeck/internal/notify"
	"github.com/mdpsec/huntdeck/internal/onepassword"
	"github.com/mdpsec/huntdeck/internal/overrides"
	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/platform/bugcrowd"
	"github.com/mdpsec/huntdeck/internal/scanhandoff"
	"github.com/mdpsec/huntdeck/internal/scheduler"
	"github.com/mdpsec/huntdeck/internal/scope"
	"github.com/mdpsec/huntdeck/internal/scopesentry"
	"github.com/mdpsec/huntdeck/internal/secretbox"
	"github.com/mdpsec/huntdeck/internal/sessionjar"
	"github.com/mdpsec/huntdeck/internal/store"
	"github.com/mdpsec/huntdeck/internal/syncer"
	"github.com/mdpsec/huntdeck/internal/testcreds"
	"github.com/mdpsec/huntdeck/internal/version"
	"github.com/mdpsec/huntdeck/internal/web"
	"github.com/mdpsec/huntdeck/internal/weblogin"
)

const shutdownTimeout = 10 * time.Second

// vncPort is the login display's VNC server, on the loopback interface
// (inside the container: only HuntDeck's noVNC proxy reaches it).
const vncPort = 5900

// app is the shared setup every database-backed command needs.
type app struct {
	cfg    config.Config
	log    *slog.Logger
	logs   *logging.Buffer
	db     *db.DB
	store  *store.Store
	syncer *syncer.Syncer
	saved  *overrides.Saved // application-owned settings, encrypted in the data directory
}

// zone is the time zone to print times in: the one chosen in Settings,
// else the product default. The loaded preference is not a reset default.
func (a *app) zone(ctx context.Context) *time.Location {
	loc, err := a.store.Timezone(ctx, config.DefaultTimezone)
	if err != nil {
		return time.UTC
	}
	return loc
}

func (a *app) close() {
	if err := a.db.Close(); err != nil {
		a.log.Error("closing database", "err", err)
	}
}

// openApp loads config, builds the logger, opens the database and applies
// migrations. quiet raises the log level to warn so read-only commands keep
// stderr clean. Failures are reported before returning ok=false.
func openApp(ctx context.Context, stderr io.Writer, quiet bool) (*app, bool) {
	cfg, err := config.Load(config.BootstrapSource(config.OSSource))
	if err != nil {
		fmt.Fprintf(stderr, "huntdeck: invalid configuration:\n%v\n", err)
		return nil, false
	}
	level := cfg.LogLevel
	if quiet {
		level = max(level, slog.LevelWarn)
	}
	log, logBuf := logging.NewWithBuffer(stderr, level, cfg.LogFormat, 2000)
	slog.SetDefault(log)

	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		log.Error("cannot create data directory", "path", cfg.DataDir, "err", err)
		return nil, false
	}
	database, err := db.Open(ctx, cfg.DBPath())
	if err != nil {
		log.Error("cannot open database", "err", err)
		return nil, false
	}
	a := &app{cfg: cfg, log: log, logs: logBuf, db: database}
	migs, err := db.Migrations()
	if err != nil {
		log.Error("invalid embedded migrations", "err", err)
		a.close()
		return nil, false
	}
	n, err := database.Migrate(ctx, migs, cfg.BackupDir(), log)
	if err != nil {
		log.Error("database migration failed", "err", err)
		a.close()
		return nil, false
	}
	log.Info("database ready", "path", cfg.DBPath(), "schema_version", len(migs), "migrations_applied", n)

	a.store = store.New(database, nil)
	a.saved = overrides.New(a.store, cfg.DataDir, config.OSSource)
	if err := a.saved.Initialize(ctx); err != nil {
		log.Error("cannot initialize application settings", "err", err)
		a.close()
		return nil, false
	}
	if err := a.applySaved(ctx); err != nil {
		log.Error("cannot load application settings", "err", err)
		a.close()
		return nil, false
	}
	// Logging is a product preference too. Bootstrap logging only covers opening
	// the store; clients and the running service use the applied configuration.
	cfg = a.cfg
	level = cfg.LogLevel
	if quiet {
		level = max(level, slog.LevelWarn)
	}
	a.log, a.logs = logging.NewWithBuffer(stderr, level, cfg.LogFormat, 2000)
	log = a.log
	slog.SetDefault(log)
	if !cfg.ReadOnly {
		if err := a.store.RefreshReportDecisions(ctx); err != nil {
			log.Error("cannot refresh report decisions", "err", err)
			a.close()
			return nil, false
		}
	}
	if err := a.store.MigrateChannelSecrets(ctx, cfg.DataDir); err != nil {
		log.Error("cannot protect notification settings", "err", err)
		a.close()
		return nil, false
	}
	// Nothing can be running yet: a row left in that state was killed with its
	// process and would hold its platform until someone noticed.
	if orphaned, err := a.store.FailOrphanedRuns(ctx, a.store.Now()); err != nil {
		log.Warn("could not close the runs a killed process left", "err", err)
	} else if orphaned > 0 {
		log.Info("closed runs left running by a killed process", "runs", orphaned)
	}
	a.syncer = syncer.New(a.store, log, 4)
	seedURL := cfg.SeedURL
	if cfg.ReadOnly { // a demo loads its own seed
		seedURL = ""
	}
	if err := autoSeed(ctx, a.store, cfg.DataDir, seedURL, nil, log); err != nil {
		log.Error("cannot load seed", "err", err)
		a.close()
		return nil, false
	}
	if cfg.ReadOnly { // shown to other people: only a signed-out seed's data
		if err := a.store.CheckSignedOut(ctx); err != nil {
			log.Error("read-only refuses this database", "err", err)
			a.close()
			return nil, false
		}
	}
	// Targets stored by an older parser are derived again, then rescored.
	if n, err := a.store.Retarget(ctx, scope.Version, scope.Targets); err != nil {
		log.Error("cannot update scope targets", "err", err)
		a.close()
		return nil, false
	} else if n > 0 {
		log.Info("scope targets derived again", "entries", n, "scope_version", scope.Version)
		if err := huntscore.Refresh(ctx, a.store, a.store.Now()); err != nil {
			log.Warn("cannot rescore after deriving targets", "err", err)
		}
		if err := a.store.RefreshHuntQueue(ctx, a.store.Now()); err != nil {
			a.log.Warn("hunt queue not rebuilt", "err", err)
		}
	}
	// The API's per-field updated_at: dated from history the first time,
	// and a seed's or an upgrade's values brought up to date.
	if err := a.store.TrackValues(ctx); err != nil {
		log.Warn("value times not updated", "err", err)
	}
	return a, true
}

// applySaved resolves the application-owned configuration. In particular, an
// unreadable access password cannot turn into an open, environment-backed app.
func (a *app) applySaved(ctx context.Context) error {
	cfg, err := a.saved.Config(ctx)
	if err != nil {
		return err
	}
	a.cfg = cfg
	return nil
}

// serve runs the server until it's stopped, starting it again after a
// restart that applies settings saved in Settings.
func serve(_, stderr io.Writer) int {
	ctx, stop := signalContext()
	defer stop()
	for {
		code, again := serveOnce(ctx, stderr)
		if !again || ctx.Err() != nil {
			return code
		}
	}
}

// serveOnce runs the server until ctx ends or a restart is asked for
// (again: true).
func serveOnce(parent context.Context, stderr io.Writer) (code int, again bool) {
	ctx, restartNow := context.WithCancel(parent)
	defer restartNow()

	a, ok := openApp(ctx, stderr, false)
	if !ok {
		return 1, false
	}
	defer a.close()
	log := a.log
	// Hold the data directory for as long as this server runs: a restore
	// elsewhere has to know it cannot swap the database underneath us.
	if release, err := lockData(a.cfg.DataDir); err != nil {
		log.Error("data directory is in use", "err", err)
		return 1, false
	} else {
		defer release()
	}
	restart := newRestarter(ctx, restartNow, log, a.store)

	var opClient onepassword.Client
	var logins map[string]weblogin.Sources
	var opResolver func(context.Context, string) (string, error)
	var opErrors map[string]string
	runtimeCfg := a.cfg
	if a.cfg.OnePassword.Enabled() && !a.cfg.ReadOnly {
		opCtx, cancel := context.WithTimeout(ctx, onePasswordResolveTimeout)
		var opErr error
		opClient, opErr = newOnePasswordClient(opCtx, a.cfg.OnePassword)
		cancel()
		if opClient != nil {
			defer func() { _ = opClient.Close() }()
			opResolver = onepassword.CachedResolver(opClient, 60*time.Second)
			a.saved.SetOnePasswordResolver(opResolver)
		}
		var envErrMsg string
		if opClient != nil && a.cfg.OnePassword.Environment != "" {
			runtimeCfg, envErrMsg = applyOnePasswordEnvironment(ctx, opClient, a.saved, runtimeCfg, log)
		} else if opClient == nil && a.cfg.OnePassword.Environment != "" {
			envErrMsg = "1Password client unavailable"
		}
		logins = loginSources(runtimeCfg, opClient)
		runtimeCfg, opErrors = resolveOnePasswordConfig(ctx, opClient, runtimeCfg, log)
		if envErrMsg != "" {
			log.Warn("1Password Environment unavailable", "err", envErrMsg)
			if opErrors == nil {
				opErrors = make(map[string]string)
			}
			opErrors["environment"] = envErrMsg
		}
		if opErr != nil {
			msg := redactOnePasswordErr(opErr, a.cfg.OnePassword)
			log.Warn("1Password client unavailable", "err", msg)
			if opErrors == nil {
				opErrors = make(map[string]string)
			}
			opErrors["onepassword"] = msg
		}
	} else if !a.cfg.ReadOnly {
		runtimeCfg, opErrors = resolveOnePasswordConfig(ctx, nil, a.cfg, log)
	}

	// With VNC on, login browsers show on one display that noVNC (in the
	// web UI) can watch; without it, or if it won't start, each login has
	// a display of its own.
	var vnc *web.VNC
	display := ""
	if runtimeCfg.VNC {
		shared, err := browser.StartShared(ctx, vncPort)
		if err != nil {
			log.Warn("login browser display for VNC not started", "err", err)
		} else {
			defer shared.Close()
			display = shared.Display
			vnc = &web.VNC{Addr: shared.VNCAddr, Dir: runtimeCfg.NoVNCDir}
			log.Info("login browser display ready to watch", "path", "/novnc/")
		}
	}
	host := loginBrowser(runtimeCfg, display, log)
	defer func() { _ = host.Close() }() // closed after the polls below, which may be using it
	if vnc == nil && !runtimeCfg.ReadOnly && !runtimeCfg.VNCDisabled {
		if _, err := os.Stat(filepath.Join(runtimeCfg.NoVNCDir, "vnc.html")); err == nil {
			if viewer, err := browser.NewOnDemandVNC(vncPort, host.Display); err == nil {
				defer viewer.Close()
				vnc = &web.VNC{Dir: runtimeCfg.NoVNCDir, Attach: viewer.Attach}
				log.Info("login browser live viewer ready (on-demand)", "path", "/settings?tab=browser")
			} else {
				log.Debug("on-demand login browser viewer unavailable", "err", err)
			}
		}
	}
	// Only an explicit disconnect or public-only configuration invalidates
	// stored authorization. A temporary provider outage is not a disconnect.
	if !runtimeCfg.ReadOnly && (runtimeCfg.GObugfree.PublicOnly || !runtimeCfg.GObugfree.Enabled() && !a.cfg.GObugfree.Enabled()) {
		if err := sessionjar.ClearOAuth(runtimeCfg.DataDir, "gobugfree"); err != nil {
			log.Warn("could not clear disconnected GObugfree authorization")
		}
	}
	platforms, err := buildPlatforms(runtimeCfg, host, logins)
	if err != nil {
		log.Error("cannot configure platforms", "err", err)
		return 1, false
	}
	if len(platforms) == 0 {
		log.Warn("no platform credentials configured; nothing will be polled (see .env.example)")
	}

	sched, err := openSchedule(ctx, a.store, platforms)
	if err != nil {
		log.Error("cannot load polling settings", "err", err)
		return 1, false
	}
	poller := &backgroundPoller{ctx: ctx, log: log, store: a.store, syncer: a.syncer, sched: sched, platforms: platforms, termsWake: make(chan struct{}, 1)}
	var infos []web.PlatformInfo
	webSyncs := map[string]platform.WebSyncer{}
	for _, p := range platforms {
		_, discloses := p.Platform.(platform.DisclosureFetcher)
		info := web.PlatformInfo{Name: p.Name(), AcceptsInvites: syncer.CanAcceptInvites(p.Platform), AcceptsTerms: syncer.CanAcceptTerms(p.Platform), Discloses: discloses}
		if cr, ok := p.Platform.(platform.CredentialReporter); ok {
			info.Credentials = cr.Credentials
		}
		if rf, ok := p.Platform.(platform.ReportFetcher); ok {
			info.Reports = rf.ReportsConfigured
		}
		infos = append(infos, info)
		if ws, ok := p.Platform.(platform.WebSyncer); ok && ws.WebSyncConfigured() {
			webSyncs[p.Name()] = ws
		}
	}
	if a.cfg.ReadOnly {
		if infos, err = heldPlatforms(ctx, a.store); err != nil {
			log.Error("cannot list the seed's platforms", "err", err)
			return 1, false
		}
	}
	notifier := notify.New(a.store, log, runtimeCfg.Timezone)
	if opResolver != nil && !a.cfg.ReadOnly {
		notifier.ResolveSecret = opResolver
	}
	progress := func(id int64) (web.RunProgress, bool) { // Settings shows a running poll moving
		p, ok := a.syncer.RunProgress(id)
		return web.RunProgress(p), ok
	}
	// The Bugcrowd submission allowance, for the polling row: tries up to five
	// open handles until one returns valid submissionThrottleCaps.
	var bcCaps func(context.Context) (bugcrowd.SubmissionCaps, bool)
	for _, p := range platforms {
		if c, ok := p.Platform.(*bugcrowd.Client); ok {
			client := c
			bcCaps = func(ctx context.Context) (bugcrowd.SubmissionCaps, bool) {
				handles, err := a.store.OpenHandles(ctx, "bugcrowd", 5)
				if err != nil || len(handles) == 0 {
					return bugcrowd.SubmissionCaps{}, false
				}
				for _, h := range handles {
					caps, err := client.SubmissionCaps(ctx, h)
					if err == nil {
						return caps, true
					}
					if ctx.Err() != nil {
						return bugcrowd.SubmissionCaps{}, false
					}
				}
				return bugcrowd.SubmissionCaps{}, false
			}
		}
	}
	deps := web.Deps{
		Log:     log,
		Logs:    a.logs,
		Metrics: web.NewMetrics(), DB: a.db, Store: a.store, Poller: poller, Progress: progress, Platforms: infos, BugcrowdCaps: bcCaps, WebSyncs: webSyncs, Schedule: sched,
		Version: version.Display(), AllowedHosts: a.cfg.AllowedHosts, Timezone: config.DefaultTimezone, Notify: notifier, VNC: vnc,
		Language: a.cfg.Language, Password: a.cfg.Password.Reveal(),
		TurnstileSitekey: a.cfg.TurnstileSitekey, ExchangeRates: a.cfg.ExchangeRates,
		Browser: host, Accounts: a.saved, Restart: restart, ReadOnly: a.cfg.ReadOnly, Chrome1PasswordExt: runtimeCfg.Chrome1PasswordExt, AIBaseURL: runtimeCfg.AIBaseURL, AIModel: runtimeCfg.AIModel, AI: aiClient(runtimeCfg), PojiaURL: runtimeCfg.PojiaURL, PojiaKey: runtimeCfg.PojiaKey, ScanURL: runtimeCfg.ScanURL, ScanKey: runtimeCfg.ScanKey, ScanReadBatch: runtimeCfg.ScanReadBatch, JevURL: runtimeCfg.JevURL, JevKey: runtimeCfg.JevKey, JevModel: runtimeCfg.JevModel, JevProxy: runtimeCfg.JevProxy, JevProvider: runtimeCfg.JevProvider, JevAccountID: runtimeCfg.JevAccountID, JevWorkspaceID: runtimeCfg.JevWorkspaceID, FeedbackEmail: a.cfg.FeedbackEmail, ClientIPHeader: a.cfg.ClientIPHeader, PublicURL: a.cfg.PublicURL, XAccount: a.cfg.XAccount, RepoURL: a.cfg.RepoURL,
		OnePassword: opClient, OnePasswordErrors: opErrors, OnePasswordFactory: newOnePasswordClient,
		SignIn: func(ctx context.Context, name string) error {
			c := poller.find(name)
			if c == nil {
				return platform.ErrNoWebLogin
			}
			if trig, ok := c.Platform.(platform.WebLoginTrigger); ok {
				return trig.SignInNow(ctx)
			}
			if ka, ok := c.Platform.(platform.KeepAliver); ok {
				return ka.KeepAlive(ctx)
			}
			return platform.ErrNoWebLogin
		},
	}
	if h := runtimeCfg.HuntMail; h.Enabled() && !a.cfg.ReadOnly {
		// Straight to Cloudflare, not through HUNTDECK_PROXY: that's for the
		// platforms' traffic.
		mail, err := huntmail.New(huntmail.Options{URL: h.URL.Reveal(), Key: h.Key.Reveal()})
		if err != nil {
			log.Warn("HuntMail isn't usable; the Email page stays off", "err", err)
		} else {
			deps.Mail, deps.MailDomains = mail, h.Domains
		}
	}
	if !a.cfg.ReadOnly {
		switch b, err := setup.Embedded(); {
		case err == nil:
			deps.MailBundle = b
		case !errors.Is(err, setup.ErrNoBundle):
			log.Warn("the HuntMail bundle built in is broken; Settings can't set HuntMail up", "err", err)
		}
	}
	seeds := &demoSeeds{st: a.store, dir: a.cfg.DataDir, log: log}
	if !a.cfg.ReadOnly {
		deps.DemoSeed, deps.SaveOwn = seeds, a.syncer.SaveOwn
		deps.RefreshStanding = func(rctx context.Context) (int, int) {
			return refreshPlatformStanding(rctx, platforms, sched, a.store, log)
		}
		deps.SyncPlatformReports = func(rctx context.Context, platformName string) error {
			c := poller.find(platformName)
			if c == nil {
				return fmt.Errorf("%s: %w", platformName, web.ErrUnknownPlatform)
			}
			rf, ok := c.Platform.(platform.ReportFetcher)
			if !ok || !rf.ReportsConfigured() {
				return fmt.Errorf("%s: reports need a login HuntDeck doesn't have", platformName)
			}
			_, err := a.syncer.SyncReports(rctx, c.Platform)
			return err
		}
	}
	if !a.cfg.ReadOnly { // a read-only copy never holds test credentials
		var onCredReady func(ctx context.Context, platformName, handle, programName, programURL string, cred testcreds.Credential)
		if runtimeCfg.OnePassword.AutoSyncCreds && opClient != nil {
			onCredReady = newTestCredSyncer(opClient, runtimeCfg.OnePassword, log)
		}
		keeper := testcreds.New(a.store, log, testcreds.Options{
			KeyPath: filepath.Join(a.cfg.DataDir, secretbox.KeyFile),
			Platforms: func(name string) platform.Platform {
				if c := poller.find(name); c != nil {
					return c.Platform
				}
				return nil
			},
			Enabled:           sched.Enabled,
			OnCredentialReady: onCredReady,
		})
		deps.TestCredentials, poller.creds = keeper, keeper
		poller.wg.Add(1)
		go func() { // the daily pass: ask for test credentials where programs hand them out
			defer poller.wg.Done()
			runCredentialPass(ctx, log, keeper)
		}()
		poller.wg.Add(1)
		go func() { // accept invitations as they come, where a platform is set to
			defer poller.wg.Done()
			poller.runAutoAccept()
		}()
		if a.cfg.ExchangeRates {
			rates := &fx.Updater{Client: fx.New("", httpclient.Options{}), Store: a.store}
			poller.wg.Add(1)
			go func() { // exchange rates, for earnings in US dollars
				defer poller.wg.Done()
				runFXPass(ctx, log, rates)
			}()
		}
	}
	if a.cfg.ReadOnly {
		deps.Accounts, deps.Restart, deps.Browser = nil, nil, nil
		deps.OnePassword, deps.OnePasswordErrors, deps.OnePasswordFactory = nil, nil, nil
		log.Info("read-only: nothing can be changed, Settings and invites aren't served, nothing is polled")
	}
	handler, err := web.NewHandler(deps)
	if err != nil {
		log.Error("cannot build web handler", "err", err)
		return 1, false
	}

	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", a.cfg.Listen)
	if err != nil {
		log.Error("cannot listen", "addr", a.cfg.Listen, "err", err)
		return 1, false
	}
	srv := web.NewServer(handler, log)

	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	log.Info("huntdeck started", "version", version.String(), "addr", ln.Addr().String(), "data_dir", a.cfg.DataDir)

	// Platforms whose credentials were just saved are polled now, so
	// Settings shows whether they work.
	if names, err := a.saved.TakePollAfterRestart(ctx); err != nil {
		log.Warn("cannot read which platforms to poll after the restart", "err", err)
	} else {
		for _, name := range names {
			if err := poller.PollNow(name, syncer.ModeQuick); err != nil {
				log.Info("platform not polled after saving its settings", "platform", name, "err", err)
			}
		}
	}

	var wg sync.WaitGroup
	if !a.cfg.ReadOnly {
		wg.Add(1)
		go func() {
			defer wg.Done()
			seeds.Run(ctx)
		}()
	}
	wg.Add(5)
	go func() {
		defer wg.Done()
		scheduler.Run(ctx, log, a.store, a.syncer, sched, scheduleJobs(platforms))
	}()
	go func() {
		defer wg.Done()
		if !a.cfg.ReadOnly { // a read-only copy sends nothing anywhere
			notifier.Run(ctx)
		}
	}()
	go func() {
		defer wg.Done()
		// Reading the scanner's answer back gets its own minute, not the queue's
		// thirty: on the thirty-minute loop the backlog moved once every half hour,
		// and a pass spent the scanner's rate budget re-reading the same few tasks.
		// Eight a minute suits an MCP that allows about ten.
		if a.cfg.ReadOnly || runtimeCfg.ScanKey.Reveal() == "" {
			return
		}
		tick := time.NewTicker(time.Minute)
		defer tick.Stop()
		client := &scopesentry.Client{BaseURL: runtimeCfg.ScanURL, Key: runtimeCfg.ScanKey.Reveal()}
		for {
			if sum, err := scanhandoff.Reconcile(ctx, a.store, client, runtimeCfg.ScanReadBatch, a.store.Now()); err != nil {
				if ctx.Err() == nil {
					log.Warn("scan reconcile failed", "err", err)
				}
			} else if sum.Done > 0 || sum.Failed > 0 || sum.RateLimited {
				log.Info("scan tasks read", "done", sum.Done, "failed", sum.Failed, "gone", sum.Gone, "rateLimited", sum.RateLimited)
			}
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	}()
	go func() {
		defer wg.Done()
		// HuntQueue is derived data: rebuild it now and then, so the table follows
		// the polls without anyone running a command.
		if a.cfg.ReadOnly {
			return
		}
		tick := time.NewTicker(30 * time.Minute)
		defer tick.Stop()
		for {
			// One HuntScore row per day: the backtest in docs/design/ai-layer.md
			// counts them as its point-in-time cuts, so they have to keep coming
			// without anyone running a command.
			now := a.store.Now()
			// The day column is UTC (huntscore writes time.DateOnly on UTC), so the
			// comparison has to be too: at 02:00 in Shanghai it is still yesterday
			// in UTC, and a local-date check would ask for a row that exists.
			if day, model, err := a.store.LatestScoreRun(ctx); err == nil && (scoreDayDue(day, now) || (day != "" && model != huntscore.ModelVersion)) {
				switch err := huntscore.Refresh(ctx, a.store, now); {
				case err != nil && ctx.Err() == nil:
					log.Warn("daily score refresh failed", "err", err)
				case err == nil:
					// One line a day, so "did today's cut land?" is answerable from
					// the logs without opening the database. Name the day that was
					// written, not the one that was already there.
					log.Info("daily score snapshot written", "day", now.UTC().Format(time.DateOnly))
				}
			}
			if err := a.store.RefreshHuntQueue(ctx, a.store.Now()); err != nil && ctx.Err() == nil {
				log.Warn("hunt queue not rebuilt", "err", err)
			}
			// The same clock hands new targets to the scanner, when the operator
			// turned that on: off is the default and the honest one.
			if runtimeCfg.ScanKey.Reveal() != "" {
				client := &scopesentry.Client{BaseURL: runtimeCfg.ScanURL, Key: runtimeCfg.ScanKey.Reveal()}
				if sum, err := scanhandoff.Run(ctx, a.store, client, false); err != nil {
					if ctx.Err() == nil {
						log.Warn("scan handoff failed", "err", err)
						notify.ReportHandoff(ctx, a.store, log, sum, err)
					}
				} else if sum.Tasks > 0 {
					log.Info("scan tasks created", "tasks", sum.Tasks, "targets", sum.Targets, "node", sum.Node)
					notify.ReportHandoff(ctx, a.store, log, sum, nil)
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	}()

	go func() {
		defer wg.Done()
		web.Warm(ctx, deps)
	}()

	exit := 0
	select {
	case err := <-errc:
		log.Error("http server stopped", "err", err)
		exit = 1
		restartNow() // stops the rest; not a restart, as exit says
	case <-ctx.Done():
	}

	again = parent.Err() == nil && restart.requested()
	if again {
		log.Info("restarting")
	} else {
		log.Info("shutting down")
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Error("graceful shutdown failed", "err", err)
		exit = 1
	}
	if exit == 0 {
		if err := <-errc; err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("http server error", "err", err)
			exit = 1
		}
	}
	wg.Wait() // in-flight polls record their outcome before the DB closes
	poller.wg.Wait()
	if err := host.Close(); err != nil {
		log.Warn("login browser not closed", "err", err)
	}
	return exit, again && exit == 0
}

func migrate(_, stderr io.Writer) int {
	ctx, stop := signalContext()
	defer stop()
	a, ok := openApp(ctx, stderr, false)
	if !ok {
		return 1
	}
	a.close()
	return 0
}

// scoreDayDue reports whether the day's HuntScore row still has to be written.
// The day column is a UTC date, so the comparison is too: at 02:00 in Shanghai
// it is still yesterday in UTC, and a local-date check would ask for a row that
// already exists every evening east of Greenwich.
func scoreDayDue(latest string, now time.Time) bool {
	return latest != now.UTC().Format(time.DateOnly)
}

// aiClient is the configured model, or nil when it is off: one place that
// decides what configured means, for the server and the settings page.
func aiClient(cfg config.Config) *ai.Client {
	if strings.TrimSpace(cfg.AIBaseURL) == "" || strings.TrimSpace(cfg.AIModel) == "" {
		return nil
	}
	return &ai.Client{BaseURL: cfg.AIBaseURL, APIKey: cfg.AIKey.Reveal(), Model: cfg.AIModel}
}

// refreshPlatformStanding fetches researcher standing concurrently from every
// enabled platform that implements platform.ResearcherStatsFetcher and stores
// each successful result under a 25s bound.
func refreshPlatformStanding(ctx context.Context, platforms []configured, sched *scheduler.Schedule, st *store.Store, log *slog.Logger) (updated, failed int) {
	rctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()

	var fetchers []struct {
		name    string
		fetcher platform.ResearcherStatsFetcher
	}
	for _, p := range platforms {
		name := p.Name()
		if !sched.Enabled(name) {
			continue
		}
		if f, ok := p.Platform.(platform.ResearcherStatsFetcher); ok {
			fetchers = append(fetchers, struct {
				name    string
				fetcher platform.ResearcherStatsFetcher
			}{name: name, fetcher: f})
		}
	}
	if len(fetchers) == 0 {
		return 0, 0
	}
	for _, target := range fetchers {
		if ch, ok := target.fetcher.(interface{ SetCapHandles([]string) }); ok {
			if hs, err := st.OpenHandles(rctx, target.name, 5); err == nil && len(hs) > 0 {
				ch.SetCapHandles(hs)
			}
		} else if ch, ok := target.fetcher.(interface{ SetCapHandle(string) }); ok {
			if h, err := st.OpenHandle(rctx, target.name); err == nil && h != "" {
				ch.SetCapHandle(h)
			}
		}
		if qh, ok := target.fetcher.(interface{ SetQuotaHandle(string) }); ok {
			h, err := st.SignalRequirementHandle(rctx, target.name)
			if err != nil || h == "" {
				h, err = st.OpenHandle(rctx, target.name)
			}
			if err == nil && h != "" {
				qh.SetQuotaHandle(h)
			}
		}
		if ku, ok := target.fetcher.(interface{ SetKnownUsername(string) }); ok {
			if cur, err := st.ResearcherStats(rctx, target.name); err == nil && cur != nil && cur.Username != "" {
				ku.SetKnownUsername(cur.Username)
			}
		}
	}

	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, target := range fetchers {
		wg.Add(1)
		go func(name string, f platform.ResearcherStatsFetcher) {
			defer wg.Done()
			rs, err := f.FetchResearcherStats(rctx)
			if err != nil {
				if errors.Is(err, platform.ErrNoWebLogin) || errors.Is(err, weblogin.ErrWaiting) {
					return
				}
				if recordErr := st.RecordStandingFailure(rctx, name); recordErr != nil && rctx.Err() == nil {
					log.Warn("researcher status not saved", "platform", name, "err", recordErr)
				}
				log.Warn("researcher standing refresh failed", "platform", name, "err", err)
				mu.Lock()
				failed++
				mu.Unlock()
				return
			}
			if err := st.SaveResearcherStats(rctx, name, rs); err != nil {
				log.Warn("researcher standing save failed", "platform", name, "err", err)
				mu.Lock()
				failed++
				mu.Unlock()
				return
			}
			mu.Lock()
			updated++
			mu.Unlock()
		}(target.name, target.fetcher)
	}
	wg.Wait()
	return updated, failed
}
