# AGENTS.md

Guidance for AI coding agents (and people) working with HuntDeck: installing
and running it for a user, and changing its code. Start with
[README.md](README.md); the reference is in [docs/](docs/).

## What HuntDeck is

A self-hosted, **single-container** Go application for bug bounty hunters. It
pulls programs and scope, **including private invites**, from HackerOne,
Bugcrowd, Intigriti and YesWeHack with the user's own credentials, stores
everything in embedded SQLite, tracks changes over time, collects public
program stats, reads the user's own reports (titles, states, dates,
bounties, timeline events and synced replies/comments, plus optional submitted report write-ups when enabled in System › Preferences › Report preferences; internal notes are never kept) for Reports and Analytics,
and serves a web UI, a REST API and plain-text exports.

It has **no accounts, by design**: it's a personal tool reached only from the
user's own machine or private network. An optional single access password
managed in System › Application & security puts a login page in front of the install; it adds no users, roles or tokens. Treat every HuntDeck database as
holding **confidential private-program data** (covered by the platforms'
terms) and every `.env` as holding live credentials.

## Installing it for a user

The README's "Deploy it with your AI agent" section is the checklist. In
short:

1. Needs Docker with Compose. Don't install system packages without asking.
2. Start without `.env`. Accounts, access protection, models and other features
   are configured in the application and saved in its data volume; see
   [docs/configuration.md](docs/configuration.md).
3. `docker compose up -d --build` builds this checkout of the fork.
4. `curl -fsS http://127.0.0.1:8080/healthz` → `{"status":"ok"}`, then
   `curl -s http://127.0.0.1:8080/api/v1/status` for programs per platform.
5. Sync & accounts › Polling schedule (`/settings`) shows whether each credential was
   accepted, or what the platform said.

Rules while doing it:

- **Never print, log, echo or repeat credentials**, TOTP secrets, session
  cookies or notification webhook URLs, and never commit `.env`, `data/` or
  any `*.db`. Enter values through the intended settings form; legacy environment values are imported once, never an ongoing fallback.
- **Keep it on localhost.** The compose file publishes `127.0.0.1:8080`;
  change the port with `HUNTDECK_PUBLISH=127.0.0.1:<port>`. Never publish it
  on `0.0.0.0` or a public interface, and never put it behind a public
  reverse proxy or tunnel: anyone who reaches it can read the user's private
  programs. For other devices, use a private network (Tailscale, WireGuard)
  and add the hostname in System › Application & security › Access & security. Prefer
  HTTPS there (`tailscale serve --bg 8080`, which keeps HuntDeck on
  `127.0.0.1`): plain HTTP across a LAN can be read by anyone on it.
- Don't use `network_mode: host`: the login browser needs the container's own
  network.
- Don't loosen the container's hardening (`read_only`, `cap_drop: [ALL]`,
  `no-new-privileges`, the non-root user).

## Running it

```sh
docker compose logs --tail 100 huntdeck          # what it's doing, errors
docker compose exec huntdeck /huntdeck status    # what's stored, recent polls
docker compose exec huntdeck /huntdeck queue     # targets ranked by "can I start today, what is it worth" (HuntQueue)
docker compose exec huntdeck /huntdeck doctor    # data directory, integrity, schema, key, disk, and how fresh the polls and queue are
docker compose exec huntdeck /huntdeck onepassword status   # 1Password provider, vault, environment, extension, binding counts
docker compose exec huntdeck /huntdeck compact   # VACUUM: return the space deleted rows leave inside the file (stop HuntDeck first)
docker compose exec huntdeck /huntdeck poll --platform h1 --mode quick
docker compose exec huntdeck /huntdeck export wildcards
docker compose exec huntdeck /huntdeck backup --to /data/backups/manual.tar.gz   # db snapshot, key, sessions; reads it back to prove it opens
docker compose exec huntdeck /huntdeck --help    # every command
git pull && docker compose up -d --build          # update this fork; migrations take a backup first
```

The API is documented in the app (`/api`) and at `/api/v1/openapi.json`;
[docs/api.md](docs/api.md) has examples.

Data lives in the `/data` volume: `huntdeck.db`, `backups/` (taken before
every schema upgrade), `sessions/` (platform logins) and `secret.key` (the
key for credentials saved in Settings). A copy of the volume is a full
backup, and as sensitive as the credentials themselves. For a consistent
copy, stop the container first:

```sh
docker compose stop
docker run --rm --volumes-from "$(docker compose ps -aq huntdeck)" -v "$PWD":/backup \
  busybox tar czf /backup/huntdeck-backup.tgz -C /data .
docker compose start
```

Don't restart or recreate the container while a poll is running unless the
user asks: in `/api/v1/status`, a poll in `last_polls` with `"finished_at": null` is still running. Saving
credentials in Sync & accounts › Account connections restarts HuntDeck in place by itself,
once no poll is running.

### Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `docker compose pull` is denied, or says there's no matching manifest for `linux/arm64` | Build it instead: `docker compose up -d --build` (the published image is amd64 only) |
| The build can't reach the network (`docker0 ... does not exist`) | Hosts without the default bridge: build with host networking, e.g. a `docker-compose.override.yml` with `build: {context: ., network: host}` under `huntdeck` |
| `421` for an unknown hostname | Open the existing allowed address or localhost, then add the hostname in System › Application & security › Access & security |
| "starter seed not downloaded; starting empty" | No internet to GitHub, or the download failed. Harmless: it fills up from its own polls. `HUNTDECK_SEED_URL=off` silences it |
| Behind a proxy, a handful of wrong passwords locks everyone out | The login budget counts the proxy's address for every visitor: set `HUNTDECK_CLIENT_IP_HEADER` to the header your proxy fills in (`X-Real-IP`, `CF-Connecting-IP`) |
| A saved connection is refused | Check its actionable status in Sync & accounts › Account connections; confirm the connection method and required verification, then save and connect again |
| `permission denied` on a host directory (`HUNTDECK_DATA_PATH`) | It must be writable by UID 65532: `sudo chown -R 65532:65532 <dir>` |
| Bugcrowd blocked for hours | Its WAF; keep `BC_RATE` at 1 or lower |
| Intigriti's website login keeps failing | Its login page scores visitors with reCAPTCHA: configure an HTTP proxy and matching login-browser time zone in Sync & accounts › Account connections, and open Sync & accounts › Login sessions to watch and solve any challenge live (on demand, no `HUNTDECK_VNC` restart required) |
| Every platform fails at once with `proxyconnect tcp: ... connection refused` | `HUNTDECK_PROXY` is set and the proxy behind it is down; it applies to every platform request, so one dead proxy stops all polling. Check it (`curl -x $HUNTDECK_PROXY https://api.hackerone.com`), fix it, or unset the variable to go direct |
| A poll is "partial" | One platform request failed; nothing is removed on a partial poll, and the next one retries. The poll history in Settings says why |
| A mail you triggered (a signup, a reset) never shows up on the Email page | A HuntMail block may have turned it away: blocked mail is bounced, never stored. Look at Project inbox › Mail activity › Blocks (or `GET /api/blocks` on HuntMail) for one covering the sender's domain or the address, unblock it, trigger the mail again, and tell the user which block it was |
| Set up HuntMail stops at a step | The token lacks a permission (the step names it; the list is on the setup page and in `docs/configuration.md`), or the domain isn't on that Cloudflare account. Fix it and run setup again: it carries on from what it already made |

## Changing the code

### Linear tracking for NightGlowww/huntdeck

For maintenance of this fork in the owner's workspace, use Linear team
`Sec-Atlas` (`SEC`), project `HuntDeck` (`P-SEC-22`). The team shares the
`SEC-*` prefix across projects. Confirm the project before updating an issue.

- Search HuntDeck for the same work first. Reuse a matching issue or create
  one in this project with the expected outcome and acceptance criteria.
  Prefix features with `[feat]`, fixes with `[fix]`, performance and maintenance
  work with `[improvement]`, and releases with `[batch]`. Skip standalone
  tickets for read-only questions, typos and formatting. Leave historical
  issues in place.
- Move active work to `In Progress`. Include the issue key in the commit or
  PR title and link the change from Linear. Use `In Review` while review or
  verification is pending. Record blockers on the same issue.
- Mark work `Done` after verifying its acceptance criteria. Record the change,
  checks, evidence and remaining gaps. For production work, verify the live
  version, health and smoke checks. Documentation-only changes need no deploy.
- For a release, summarize the delivered issues and production checks in a
  project update. Use a plain `vX.Y.Z` release number and record the commit
  separately. Keep credentials, private programs and sensitive reports out
  of Linear and public commit messages.
- For a production release of this fork, update the dated CHANGELOG entry,
  verify the tag and commit, then use `make release VERSION=vX.Y.Z` on clean
  `main`. This pushes the branch and tag together, deploys that tag through
  GitHub Actions with `skip_tests=true`, and publishes the GitHub Release
  after the deployment job succeeds. Keep the idle guard and smoke checks.
  For an interrupted run follow [the release procedure](docs/deploy.md#release-this-fork).
  If CI fails, repair or retry the failed step. Direct SSH deployment is
  reserved for an explicitly requested manual deployment.

### Layout

```
cmd/huntdeck/          main + subcommand wiring only (no business logic)
cmd/huntdeck-mcp/      the MCP server over stdio (internal/mcpserver): tools over the REST API
internal/config/       typed runtime settings, validation and one-time legacy input metadata
internal/secretbox/    encrypts values saved in Settings (AES-GCM, key file in the data directory)
internal/overrides/    application-owned encrypted settings and atomic legacy import; never an env fallback
internal/onepassword/  first-class 1Password Vaults (Service Account & Connect), Environments, op:// resolution and test-cred items (docs/1password.md)
internal/db/           SQLite open/pragmas, migrations runner, migrations/*.sql
internal/store/        ALL SQL lives here
internal/httpclient/   shared rate-limited, retrying, redacting HTTP client
internal/browser/      minimal Chrome driver (CDP over a pipe) for logins needing a real browser
internal/weblogin/     website logins in that browser: page-by-page sign-in, login history, TOTP
internal/sessionjar/   cookie jar that keeps a web login's session on disk across restarts
internal/platform/     Platform interface + one package per platform, plus fake/, independent/ (programs added by hand) and custom/ (custom sources)
internal/scope/        identifier parsing, target expansion, host matching
internal/totp/         RFC 6238 codes for platform logins
internal/huntmail/     reads the user's HuntMail inbox (a catch-all on their Cloudflare): the Email page and program Email tabs;
                       setup/ deploys HuntMail to their Cloudflare from bundle/ (copied from a HuntMail release, never edited)
internal/humanize/     money and durations as pages show them
internal/fx/           exchange rates (European Central Bank) for earnings in US dollars
internal/logging/      the slog setup, with secrets redacted
internal/version/      the version stamped in at build time
internal/syncer/       poll orchestration + diff engine → changes
internal/scheduler/    runs quick/full polls on their intervals
internal/huntscore/    HuntScore: scores programs from stored data (no SQL, no I/O of its own)
internal/huntqueue/    HuntQueue: evidence-based relative target priority (deterministic, no LLM)
internal/reports/      your own reports: states, groups, earnings and Analytics, from stored reports (no SQL, no I/O)
internal/notify/       notifications: Discord, Telegram, webhook; outbox with retries
internal/seedfetch/    a new install's one download of the starter seed
internal/web/          UI pages, REST/text API, host guard, templates/ and static/ (embedded)
<package>/testdata/    sanitised fixtures only, next to the package that uses them
```

### Commands

```sh
make build        # bin/huntdeck and bin/huntdeck-mcp (docs/mcp.md)
make test         # go test -race -timeout 30m ./...
make lint         # go vet + golangci-lint
make vuln         # govulncheck
make check        # gofmt, vet+lint, race tests, govulncheck and i18n: every change must pass it
make i18n         # report interface copy the templates still write in English
make docker       # build the image
make run          # local server on 127.0.0.1:8080, data in ./data
make release VERSION=vX.Y.Z                     # publish through GitHub Actions (docs/deploy.md)
python3 -B scripts/release_test.py              # disposable release fixture, no network
python3 scripts/ci.py --base HEAD~1 --dry-run   # preview the latest commit's push checks
python3 -B scripts/ci_test.py                   # verify the push selection rules
node scripts/ui-audit.mjs --base URL --sizes 390,1280,1400 --out /tmp/ui   # screenshots for a visual check
node scripts/mobile-audit.mjs --base URL --out /tmp/hd-mobile   # navigation, search width, touch targets and theme persistence
HUNTDECK_PERF_DB=/path/to/copy.db go test ./internal/store/ -run TestPerf -v   # time the hot queries on real data
scripts/bench.sh [--check] [--cold]  # page latencies; --check enforces the budgets, --cold adds a restart's first hits (docs/performance.md)
scripts/perf-snapshot.sh -o FILE     # one record of pages + probes, to compare two releases
scripts/perf-diff.py A.md B.md       # that comparison, largest change first
```

Run `make check` before calling a change done, and `make docker` for changes
to the container. If you couldn't run something, say so. Neither lint tool has
to be installed: `make lint` runs golangci-lint through `go run` when the binary
isn't on the PATH, and `make vuln` does the same for govulncheck (both then need
the module proxy). They fail when they cannot run: a lint that silently skipped
itself was green for a day of changes.

### Application configuration contracts

- Normal users configure features in the product, not `.env`. `app_settings` is
  authoritative after `Saved.Initialize`; legacy `env.*`, values, aliases and
  credential files are imported once and never revived by a clear or reset.
- Start from `config.BootstrapSource`, open the database, initialize and validate
  stored configuration, then build clients. An unreadable access password must
  never become an open gate. Do not replace a missing key while ciphertext exists.
- Timezone and polling keep their existing preference owners. Reset means product
  defaults. Migration preserves effective settings and existing login sessions.
- Notification connection settings use the same key and bind ciphertext to channel
  ID and type. A broken channel is unavailable, not an empty working connection.
- Platform sign-ins share `weblogin.Account` and `Sources`. Fetch bound
  passwords at sign-in and live OTPs at the challenge. Never use a startup
  code, TTL cache or local fallback for a failed binding. Bulk login binding
  verifies whole accounts from a single vault before saving. Bugcrowd prefers
  Google Authenticator and supports Bugcrowd Legacy OTP. Test both the
  browser and IDX paths with local fixtures and a fake provider. HackerOne
  may show a masked authenticator field and a security key on the same page.
  CyberBay accepts an explicit country code separated by a hyphen or space.
- Account and Browser page renders must not fetch 1Password codes. Explicit
  previews resolve one field and stop at expiry. Idle session maintenance
  observes local deadlines, with a daily fallback, independently of polls.
- Operational readers use `db.OpenReadOnly` / `loadReadOnlyConfig`, never `openApp`
  with its migration, seed and poll-repair side effects. `huntdeck session` writes
  an exclusive private cookie file; scripts do not print credentials or source `.env`.
- GObugfree can offer several authenticators. Match the device to the code
  source. Keep labels in the browser and never cycle through devices.
- Keep `GET /api/v1/accounts` and `huntdeck_accounts` metadata-only and
  private. Reuse Settings connection decisions without querying providers.
  Treat incomplete report lists as partial reads. Never mark reports gone
  based on missing arrays, duplicate pages or truncated listings.
- A recent successful listing may show **Last sync OK** after restart.
  Only live credential or session evidence may show **Connected**. Keep the
  Accounts rail, details and counts in sync without reading the vault.
- Save, applying and verified connection states are different. Test actual form
  submission, secret retain/replace/clear, pending application and actionable
  failures. Use fake providers; configuration work does not authorize real scans,
  model calls or notification sends during development checks.

### Scope review

- Keep `POST /api/v1/scope/validate` and `huntdeck_scope_validate` bound to
  one original program. Preserve order and repeats, explicit exclusions,
  historical withdrawals, and the timestamp of the last successful check.
  Only a positive current result can set `in_scope`. Never trigger a poll
  or external task. Keep saved notification subscriptions intact.
  See `TestScopeValidation` and `TestScopeRevocationDelivery`.

### Ranking and decision contracts

- HuntScore and HuntQueue expose independent model revisions. Comparisons require
  compatible model/preset snapshots and complete outcome windows; a count of
  snapshots is never a validation verdict. `docs/design/strengthening.md` records
  the current upgrade and `docs/web-ui.md` describes the evidence UI.
- Program payment evidence separates advertised ranges from reported totals
  and estimates. Count distinct paid reports, average only visible amounts
  and date only explicit awards. Keep `TestProgramPayoutEvidence` and
  `TestPaymentsFor` aligned with the public payment feed.
- Missing, stale and true-zero inputs are different. Monetary comparisons must
  carry their currency; unknown units must never be treated as face-value USD.
- Every queue entry point uses `QueueInput.ScoringInputs`; do not assemble a
  second partial Inputs in a CLI, audit or renderer. Explain and Score share the
  same calculation. Current eligibility is rechecked when reading rows/counts.
- `paying` is the compatible program-level filter; `bounty` is target-level reward
  eligibility. Filtering precedes per-program representative selection/pagination.
- A selected scanner handoff applies its program/targets before the limit, posts
  the reviewed set, and rechecks eligibility after the external opinion. No-match
  or invalid selections must never fall back to global work. Use fake scanners
  for verification; development checks do not authorize real target scans.
- `ranking_snapshots` and ranking history are local/private derived data and are
  excluded from seeds. Each daily queue head and its exact `queue_score_sources`
  and `queue_score_inputs` commit together. Keep chart refreshes independent of
  those records, including an empty capture. Never repair unknown legacy
  provenance by inventing dates or model revisions. Observed report amounts
  are not a complete payout ledger.

### Navigation

Keep the board and queue pinned. The primary groups in
`internal/web/navigation.go` own the sidebar, keyboard shortcuts, mobile
dock, quick navigation and management directories. Projects & scope
includes the library, invites, targets, scope check, changes and project
inbox. Reports & performance owns reports, their retest and analytics tabs,
and standing. Platform data separates disclosed reports, bounty payouts
and stats. Never mix private program changes into the public feeds.

Sync & accounts opens the schedule directly and owns account connections,
login sessions and 1Password. Integrations owns development interfaces and
external tools. System owns preferences, application security, notifications
and logs. Keep methodology reachable with the queue and scoring settings.
Use `visibleSettingsTabs` and the resolved settings tab, including form
errors. Preserve URLs, account-return parameters and field anchors.
See [Navigation](docs/web-ui.md#navigation) and `TestNavigationBoundaries`.

Blue White is the default when no palette has been chosen. Preserve saved
choices, including an explicit Midnight. Keep palette IDs stable in
`display.go`, `theme.js` and `00-theme.css`.
A hover preview must be reversible. Commit only an explicit selection
to browser storage. Check both the theme menu and Appearance settings
with the native Chrome mobile audit. Test text on tinted chips as well
as on plain surfaces.

Keep the schedule overview and editor on one set of latest runs. The
overview must retain failed and pending credential states and problems in
the other sync mode. The schedule filters use the same connection and
sync states. Preserve drafts across filters and keep unsaved terms
consequences visible. The one-off menu posts only its selected mode.
Opening an editor or a menu never starts a sync. Keep report counts
separate from private report bodies. Copy shared summaries before sorting,
and invalidate displayed poll times on database changes. See
`TestScheduleSummaryKeepsIndependentFailures`, `TestSettingsReadBoundaries`,
`TestWorkspaceRefreshAfterPoll` and the opt-in configuration browser fixture.

The queue uses a separate, full-width table row for each score disclosure.
Keep record navigation on the data rows only. Preserve the native disclosure
when scripting is unavailable. See `TestQueueDisclosureLayout` and
`TestListUXGuards`.

### Report compatibility

Preserve the distinction between a reported state, a dated decision and
post-closure activity. Keep the original event kind for notification logic.
Record official feedback separately from the optional submitted text. A
listing-only poll must retain details. A body clear must remove all local
versions. Keep review writes append-only and local, and build the export
from an explicit allow-list. See `TestReportFeedbackSurvivesListing`,
`TestDecisionEvidence`, `TestMirroredSubmissionAndUnknownCaption`,
`TestReportRetestFlow`, `TestReportEvidenceRedaction`
and `TestEncryptedSessionRenewal`. Only the service manages OAuth renewal.

An ordinary comment, assignment or changed activity timestamp after closure
is a low-confidence signal. Use the same decision projection for stored
history and new activity. Keep report reviews local and revision-checked.
An explicit null completion time stays unknown, independently of the write
date. See `TestReopenSignalThreshold`, `TestRefreshReportDecisions`,
`TestPostClosureActivityIsSeparate` and `TestMCPReportRetestUnknownTime`.
Queue metadata does not verify network access. Keep `metadata_ready` and its
legacy `ready` alias consistent and leave unknown `egress_verified` null.

The local changes through [mdpsec/huntdeck v1.8.1](https://github.com/mdpsec/huntdeck/releases/tag/v1.8.1)
were ported by commit, independently of this fork's own version tags.
Keep raw platform labels separate from the normalized report groups used by
filters and analytics. Monthly duplicate rates use the submission month
and the same decided-report denominator as the overall rate. No decisions
means a null rate. Do not include comment bodies, write-ups or internal
notes in comment notifications. See `TestReportCommentNotices` and
`TestReportStateNames`.

### Performance

The numbers, the budgets and the history are in
[docs/performance.md](docs/performance.md). The workflow they fit into:

- **After a change that touches SQL, indexes or templates:** `scripts/bench.sh --check`.
  It exits 1 when a page's warm time is over 50 ms or an API route's over 100 ms.
- **After a change that touches start-up, the warm-up or a memo:** run
  `scripts/bench.sh --cold --check` right after a restart (900 ms per route).
  A first hit is waiting on cold pages; what matters is that it does not grow.
- **Queries:** with `HUNTDECK_PERF_DB` set to an unpacked `huntdeck backup`
  snapshot, `go test ./internal/store/ -run TestPerf -v` times every read that has
  been slow or sits on a page's critical path. When one
  of them regresses, `EXPLAIN QUERY PLAN` on that copy: a `USE TEMP B-TREE FOR ORDER BY`
  over the page's filter has meant a missing index every time so far.
- **Every deploy writes a record** to `perf/` beside the compose file (the last ten
  are kept) and prints one line: `every route inside its budget`, or the routes
  that are over it. That line never fails a deploy. Compare two records with
  `scripts/perf-diff.py A.md B.md`.

A performance change is kept only with a before/after number from one of those
runs; a change that cannot show one is reverted (that is why the reader pool and
a board memoisation are not in the code).

Two checks guard the interface itself: `make i18n` reports interface copy a
template still writes in English (the scripts have their own small catalog and
a test that every message they ask for exists), and `TestPaletteContrast`
reads `static/css/00-theme.css` and fails when a palette's text drops below
WCAG AA (4.5:1) on the surfaces it sits on, in light or dark.

A third check reads what the browser renders: `scripts/i18n-audit.mjs` loads each
page in Chinese and lists the runs of Latin words that are not a brand, a host
or a file name, which is where a handler's sentence or a plural key printed raw
shows up. It takes `--baseline scripts/i18n-audit-baseline.json` and exits 1
when a page grows past its recorded count, so new English copy fails a check
instead of being found by eye a month later. Re-record the baseline with the
same run only when the drop is deliberate.


Two failure shapes are worth naming, because both are silent:

a page's markup can sit outside its `{{define}}` and Go executes the named
template without complaint - the scan page's handoff panel never rendered for
its whole life that way, and `TestNoTemplateTextOutsideDefine` now fails on it;
and a translated string may hold template code as its own text (the DKIM
tooltip's does), so anything that reads templates by cutting at the first `}}`
must be quote-aware, or it unbalances the file it is reading.

Three more guard the reference: `TestEnvVarsAreDocumented` fails when a parsed input lacks application/bootstrap
ownership or its reference; `.env.example` contains only deployment inputs,
`TestEveryToolIsDocumented` fails when an MCP tool and `docs/mcp.md` disagree,
and `TestEveryCommandIsDocumented` fails when a CLI command and `docs/cli.md`
disagree in either direction.

### Ground rules

1. **Never leak private data or secrets.** Don't log credentials, tokens,
   cookies or `Authorization` headers (use the redacting logger and HTTP
   client). Fixtures in `testdata/` are sanitised: fake handles, fake domains
   (`example.com`, `*.example.net`), fake IDs; never real platform
   responses. No telemetry, no CDN assets, no outbound calls except to
   configured platforms, notification channels, the user's HuntMail (and
   Cloudflare's API while HuntMail is set up), the one-time starter-seed
   download and, with earnings in other currencies, the European Central
   Bank's exchange rates (`internal/fx`; `HUNTDECK_EXCHANGE_RATES=false`
   turns them off).
2. **Never record a removal that didn't happen.** Programs and scope entries
   are only marked removed from a *complete* listing or fetch. Partial runs
   may add and update, never remove.
3. **Be polite to platforms.** All platform HTTP goes through
   `internal/httpclient`: per-platform rate limits, `429`/`Retry-After`,
   bounded retries with backoff and jitter, context cancellation. No
   unbounded retry loops, no package-level rate limiters or other global
   state.
4. **One container.** Nothing that needs a second service (no Postgres,
   Redis or external queue): SQLite is the database and the job queue.
5. **The pipeline moves as one piece.** [docs/pipeline.md](docs/pipeline.md)
   lists every link — queue → handoff → scanner → report — with the test that
   holds each shut. Touching one link means running that link's tests (named
   in the doc), and adding a link means adding a guard and a row to the
   failure catalogue. The links broke six ways in one week: newest-first
   batch, record after start, a CLI without the second opinion, a suppressed
   `confirm()`, a marker truncated out of the reasons, a digest channel left
   out. Every one was silent.
6. **No accounts.** HuntDeck deliberately has no users, roles or per-user
   identity; don't add any. The gate is the optional single access password
   (application settings, `internal/web/auth.go`): one password, one signed
   cookie, no identity behind it. `api_tokens` (migration 0065) adds one
   narrow exception for scripts: a token is another key to the **same** gate,
   carries no identity, is stored only as a SHA-256 digest, and is revoked from
   the API page. Adding a token must never grow into roles or scopes. Protection is where it's reachable plus the
   guards in `internal/web`: `hostGuard` (DNS rebinding),
   `http.CrossOriginProtection` (CSRF), and a strict CSP (HuntDeck's own
   scripts, styles and connections only), a `same-origin` referrer policy
   (other sites get no referrer; `no-referrer` would make browsers send
   `Origin: null` on HuntDeck's own posts, which over plain HTTP the CSRF
   check must refuse), `frame-ancestors 'none'`.

### Go conventions

- The Go version pinned in `go.mod`; `gofmt`/`goimports` clean.
- Standard library and `golang.org/x/*` first; a new third-party module
  needs a one-line justification in the pull request. SQLite is
  `modernc.org/sqlite` (pure Go, `CGO_ENABLED=0`).
- `context.Context` first on anything that does I/O, and honoured. Wrap
  errors with context (`fmt.Errorf("hackerone: list programs page %d: %w", n, err)`);
  don't log *and* return the same error. Log with `log/slog`.
- **User-visible text is produced in templates.** Go supplies data and, where the
  words are fixed, a translation key the template renders through `{{T}}`; it
  never builds a sentence. Three leaks shipped this way before the rule: "32d to
  decision", "accepted at the last poll" and "backlog cleared" sat in a Chinese
  page in English because a struct field held the literal.
- Small files: split by topic before about 600 lines. Build anything two
  pages need once (a partial in `templates/partials/`, a shared script, a
  stylesheet in `static/css/`, joined in name order).
- No package-level mutable state and no `init()` side effects beyond
  registering migrations and templates; dependencies come in through
  constructors.
- Platform packages implement `platform.Platform` (plus optional interfaces
  such as `KeepAliver`, `StatsFetcher`, `CredentialReporter`) and **never**
  touch the database: they return plain structs, and `internal/syncer`
  persists and diffs.
- API: every route is declared once in `apiRoutes` (`internal/web/server.go`)
  and described in `internal/web/openapi.json`; responses are named types in
  `internal/web/apitypes.go`. Registering a route on the mux instead makes it
  invisible to the API page, the spec and every guard —
  `TestAPIRoutesAreDeclaredOnce` fails on it. The tests say what's missing.
- Database: SQL only in `internal/store`. Migrations are append-only: never
  edit one that has shipped. A new table or column is also listed in
  `internal/store/seedspec.go` as copied into seeds (public platform data
  only) or left out (anything of the user's); `TestSeedSpecCoversSchema`
  fails until it is. Timestamps in UTC, RFC 3339. One program's writes in
  one transaction.
- **A guard carries the way it fails.** For every check meant to catch something,
  make it fail once on purpose — put the bug back, or point the gate at a world
  that is wrong — before trusting it. Three tests here were green and could not
  fail: the queue's gated count was compared with an empty filter, where filtered
  and unfiltered SQL are the same statement; the MCP page's required-argument
  check read its expectation from the code under test, so it skipped itself when
  that code stopped working; and the row that says a column is required was never
  populated, which nothing noticed. Every guard added since is proved by
  reverting its fix.

- **Say what you will watch before you change anything.** Three times this project
  mistook a broken measurement for a fix: a page's row count taken from a header
  cell (so filtering could not possibly show), a cache key that omitted the filter
  (so the filtered view was served the plain list - every unit test green, the page
  unchanged), and a summary that printed "read 0" whether there was nothing to read
  or the scanner had refused. In each case the code was fine to read and the
  number was wrong. Name the observable first - the row count in the body, the
  total in the filter's own words, the line that separates "nothing to do" from
  "could not do it" - and check it goes red when the fix is reverted.
- **A gate is an observation too, and it can lie the same way.** The deploy grew a
  check that refuses to ship when the performance snapshot measures fewer routes
  than last time. Its two counts come from SSH, the script runs under
  `set -euo pipefail`, and a remote command exiting non-zero aborted the whole
  deploy *after* the release had gone out: service healthy on the new version, exit
  code 2, no message. A simulation of the gate's logic passed; the real deploy
  failed twice. So: run a new gate's failing path against the real system (a deploy
  that must exit 0, a page that must be refused), not against a hand-written
  snippet of its condition, before believing it.

- **A page is not reviewed until its empty and error states have been seen.** The
  email page was signed off as clean in a screenshot of a list with mail in it; its
  empty state was English - "No mail yet. Make an address on a program's Email tab…"
  - and had been since it shipped, because nothing ever rendered that branch. The
  same is true of a form's error line, a failed load, and a page with no rows. Cheap
  way in: a query that matches nothing (`?q=zzzznomatch`), a view of a service that is
  not configured, and a filter combination with no results.

- **When a page cannot be screenshotted, render it and read the text.** The mail
  message page cannot be reached on an instance without HuntMail: in the fixture it
  renders in a test, and stripping the tags off that body prints every word the
  reader sees - which is how "to", "Program?" and a tooltip in English turned up on
  a page that four content assertions had called fine. Text beats a screenshot here:
  a tooltip and a collapsed section never appear in one.

- Tests are table-driven. Platform clients are tested against `httptest`
  servers replaying fixtures (pagination, 429, 5xx, auth failure, partial
  failure); the sync engine with `internal/platform/fake`, including "a
  second identical poll yields zero changes". Live tests against real
  platforms are opt-in (`HUNTDECK_LIVE_TESTS=1`) and never part of
  `make check`.

New platform: [docs/adding-a-platform.md](docs/adding-a-platform.md) lists
every place one is wired in; for programs only, a
[custom source](docs/custom-sources.md) needs no Go at all.

### Security checklist for every change

- [ ] No secrets, tokens, cookies or private program data in logs, errors
      shown in the UI, fixtures or commits.
- [ ] State-changing endpoints use POST (never GET), so cross-site protection
      applies; `hostGuard` and `CrossOriginProtection` aren't bypassed.
- [ ] User input reaches SQL only through parameters; template output goes
      through `html/template` escaping.
- [ ] New outbound destinations are documented and only contacted when the
      user configured them.
- [ ] The container still runs as non-root with a read-only root filesystem.

### Pull requests

Small and focused, with a clear description; update the README, `docs/`
and this file when you change behaviour, configuration, layout or
commands. Never include `.env`, databases, `data/`, real credentials or
real private-program data. Security problems go through
[SECURITY.md](SECURITY.md), not public issues.
