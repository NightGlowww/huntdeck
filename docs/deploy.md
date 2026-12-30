# Deploying HuntDeck

This fork is delivered as one source-built container with a persistent data
volume. The default host binding is localhost. A new installation needs no
`.env` file: open the product to connect accounts and configure features.

## 1. Build this checkout

```sh
docker compose up -d --build
```

The default image name is `huntdeck:local`. It contains this fork's code, Chrome
or Chromium, and the optional browser viewer. Both `Dockerfile` and
`Dockerfile.prod` also bake read-only Chrome/Chromium managed policies for the
official 1Password extension (`aeblfdkhhhdcdjpifhhbdiojplfjncoa`), inactive
until enabled in **System › Application & security › Login browser**. The upstream
published image is a different distribution and does not include this fork's
changes.

## 2. Adjust a source build

The build needs Docker Hub (base images), `proxy.golang.org` (modules),
`dl.google.com` (Chrome) and `github.com` (noVNC). Where one of those is slow
or blocked, two build arguments help:

```sh
docker compose build \
  --build-arg GOPROXY=https://goproxy.cn,direct \
  --build-arg WITH_NOVNC=0
```

`GOPROXY` picks the module proxy; `WITH_NOVNC=0` skips the browser viewer
(`HUNTDECK_VNC`), which nothing else depends on.

## 3. A binary built elsewhere, wrapped in the image already there

When the host cannot build at all (a mainland network where GitHub's release
CDN times out, say), compile on a machine that can and ship the binary:

```sh
scripts/deploy.sh --host prod-1 --mode binary
```

That script runs `go vet` and the tests, cross-compiles `linux/amd64` with
`CGO_ENABLED=0`, copies the binary and `Dockerfile.prod` to the host, builds
`huntdeck:local` **around the image the host already has** (so Chrome and the
fonts stay), restarts the service and waits for `/healthz`. Point the service
at that image once, with a `docker-compose.override.yml`:

```yaml
services:
  huntdeck:
    image: huntdeck:local
```

`--mode full` instead rsyncs the whole checkout and lets the host build
(`docker compose build`). `--dry-run` prints every command without running it.

### Application configuration upgrade

Version 2 imports functional configuration into the application database on the
first start. Keep the existing deployment inputs available for this first start;
do not delete a credential source before the import and effective-configuration
comparison succeed. Access protection, proxy routing and sync intervals must
remain equivalent. The `secret.key` file is part of the configuration backup.

Once the stored configuration is verified, remove functional variables and their
legacy file/alias references from the host environment or Compose overrides.
Keep only deployment locations and port/volume placement where needed, then
recreate the container after the complete active-poll census is idle. Recheck
access with a newly generated private session and confirm the same settings
survive without the old inputs. Store any rollback copy of the old environment
encrypted, not as a second plaintext `.env.bak`.

The source build for this fork is `docker compose up -d --build`. It uses
`huntdeck:local`; `docker compose pull` does not install this fork's changes.

## Release this fork

For production on NightGlowww/huntdeck, start on clean `main` with Git and
the GitHub CLI authenticated to the fork. Commit a dated
`## [X.Y.Z] - YYYY-MM-DD` section in CHANGELOG.md. Replace `vX.Y.Z` below
with the same version.

```sh
python3 -B scripts/release.py vX.Y.Z --dry-run
make release VERSION=vX.Y.Z
```

1. The command checks the proposed commit, release notes and existing tags.
   It accepts a matching annotated tag or creates one. `make release-tag`
   remains available for local preparation.
2. A single atomic push updates `main` and that tag on `origin`. Other local
   tags stay private. The command verifies the remote commit and tag object.
3. The command dispatches `ci.yml` on the version tag with `skip_tests=true`.
   The runner verifies the release, builds the tagged source and waits
   for the complete poll census to be idle. Deployment runs health, access,
   smoke and version checks and writes a performance record.
4. The command checks the run's tag, commit and successful `deploy` job,
   then publishes the matching CHANGELOG section as the GitHub Release.

**Recovery.** If the push failed, correct the cause and repeat the release
command. After a successful push, use
`python3 -B scripts/release.py vX.Y.Z --resume`. It looks up the tag's run
and waits for it or uses its successful result. If no run exists it dispatches
one. Inspect a failed run and retry it in Actions once the cause is fixed.
A failed or skipped deployment cannot publish notes. If only publication
failed, resuming reuses the successful deployment. If a tag's workflow
failed and only release tooling or docs changed on main, resuming can use
that repaired workflow. The runner verifies the remote annotated tag and
checks out its exact commit before building. Keep the original tag fixed
and use a new version for changed application code.

### What a push checks

A push to `main` checks changed files without deploying. For an atomic release
push, the branch job recognizes the tag on its commit and leaves the release
to the explicit dispatch. Manually creating a tag does not deploy the versions
using this workflow. Older tags retain their historical workflow definitions.

Use `python3 scripts/ci.py --base HEAD~1 --dry-run` to inspect the selected
checks. Go checks include vet for affected packages. A migration includes
both `internal/db` and `internal/store`. Missing history triggers a full
check. Shared Web helpers and Web Go code select all Web shards. CI and
deployment helpers have focused, isolated checks. To run the selected checks
on a version before deploying it, manually dispatch that tag with
`skip_tests=false` and use `--resume` for publication.

The `nightly` workflow runs the full audit on code PRs and manual requests.
It skips PRs limited to illustrations, design notes and other documentation
outside the tested references.

### Recreate only after polls finish

Both deploy modes finish building first, then run `scripts/deploy-idle.py`
immediately before `docker compose up`, in the same remote shell. The guard
requires the existing container to be running, host Python 3, and the same sudo
access already used for Docker. It asks the current container's `huntdeck session`
command for a private cookie file and verifies it against loopback status. It
never prints a password, cookie or response body. Temporary files in the container
and on the host are removed after use.

The API's `last_polls` is **not** a complete active-poll census: it selects the
latest row per platform/mode, while a normal poll and a single-program refresh
have separate leases. A newer finished refresh can hide a still-running poll.
The guard therefore also locates the container's mounted database through Docker
and opens it read-only, including its live WAL. It counts **all** rows with
`status='running'` or no `finished_at`, without a history limit. This works with
the already-running v1.10.7 binary; no new endpoint is required.
The queries belong to `internal/store/deploy_active_polls.sql` and the
`appsettings_*.sql` resources; both deploy modes ship them and the helpers use
read-only connections. An old binary may use a temporary legacy authentication
bridge only when it explicitly lacks `session`, the schema is 1–80, and no
application configuration has been migrated. Missing/corrupt modern metadata
never re-enables the old environment password.

The default URL remains `http://127.0.0.1:8080`. If `HUNTDECK_PUBLISH` selects a
different loopback port, pass the same origin to `--url`, for example
`--url http://127.0.0.1:8081` for `HUNTDECK_PUBLISH=127.0.0.1:8081`. The guard,
health checks, smoke and performance records all use this URL. Only an HTTP
loopback origin is accepted; the guard stays on loopback and does not expose the stored password.

Active polls are checked every five seconds for up to 300 seconds. Change the
deadline with `--idle-timeout SECONDS`; `0` performs one check and refuses if busy.
Container discovery, authentication, HTTP/JSON or database read failure refuses
recreation immediately. A timeout also exits non-zero; it never falls through
to `compose up`. No polling settings are changed, and a refused deploy can be
retried after the polls finish. Initial installation, with no running container,
still uses the Compose installation flow above.

CI uses this same guard rather than a separate waiting loop. Do not run a manual
deploy alongside CI: workflow concurrency serializes CI, but the script's lock
belongs to the machine invoking it, not to every possible deploy client.

`python3 scripts/deploy-idle-gate.py` exercises the real deployment script in
both modes using a loopback HTTP fixture, SQLite files and fake SSH/Docker tools.
An idle case must finish the script successfully and call `compose up` once;
active, hidden-active and failed-observation cases must never call it. The gate
also rejects credential/cookie output. Both modes use the same idle guard.
On a main push that changes the guard or deployment script, `--push` runs all
28 cases through the production binary path and three through the full build
path (idle, hidden active poll, failed status request). The default command,
`make gates` and the full PR audit exercise all 56 cases.

## Additional checks and manual deployment

These commands are available for an explicitly requested audit or manual
installation. A production release uses the [release command](#release-this-fork).

| Step | What it proves | Time |
|---|---|---|
| `make check` | gofmt, vet+lint, the race tests, govulncheck, i18n. The long one is `internal/web` under `-race` (about 4.5 minutes here) | ~6 min |
| `scripts/bench.sh --check` | every route inside 50 ms (pages) and 100 ms (API) on the target host | ~15 s |
| `make docker` | the image still builds: multi-stage, the browser, the noVNC assets, `/data` owned by 65532. Deploys that ship a binary never touch this, so it is the one that rots quietly | ~2 min, 1.2 GB |
| `scripts/deploy.sh --host HOST --mode binary` | the deploy itself: build, ship, restart, and the perf record it writes to `perf/` | ~40 s |
| `make smoke URL=…` | 21 checks against the running instance, after the restart it just did | ~10 s |
| `go run golang.org/x/tools/cmd/deadcode@latest -test ./…` | nothing is unreachable once tests count. Without `-test` it flags interface methods (`Secret.String`, `Secret.LogValue`) and test-support helpers, so read the list before deleting anything | ~40 s |
| `huntdeck doctor` on the host | schema, integrity, foreign keys, free space inside the file, **poll and queue freshness**, key, backups | ~2 s |

Two of those were added after they caught something: `bench --check` found a
route at 780 ms after an index was missing, and `make docker` had never run in
this tree before it was checked by hand.

A deploy is not a release until the smoke run after it passes: the restart is
the part that fails, and it fails after the script has already said done.

For mobile shell changes, also run `node scripts/mobile-audit.mjs --base URL
--out /tmp/huntdeck-mobile --cookie-file /private/session.cookies`. Generate
the private file with `huntdeck session` or `scripts/auth_helper.py`; remove it
after the check.
It uses Chrome's native CDP interface to check phone, tablet and desktop
navigation, touch targets, stacking, scroll/focus restoration, and empty states.
The JSON report contains geometry and pass/fail results; screenshots can contain
private program data, so keep the output local and do not commit it.

On phones, **Menu** opens the navigation and language/sign-out actions in one
scrollable panel. Tap outside it or press Escape to return to the page; selecting
a page or widening the viewport also closes it. The compact header stays
available while scrolling, and background content cannot scroll under the menu.

## When something is off, ask doctor first

```sh
docker compose exec huntdeck /huntdeck doctor
```

It looks at the data directory rather than the app: writable? schema version
against this binary (`up to date`, `migrates on next start`, or `newer than this
binary`), `secret.key` present and private, how many platform sessions and
pre-migration backups are there, and how much space is left. Every `FAIL` line
exits 1, so it can gate a deploy.

## Access control: pick one gate

HuntDeck has **no accounts** by design. There are two ways to keep a copy on a
public address private, and one of them is enough:

- **Access password in System › Application & security › Access & security**: the app's own login page, one
  password, one signed cookie (30 days, 8 attempts per 10 minutes). Localized,
  themed, and it holds the session so the browser does not ask twice.
- **The proxy's HTTP Basic Auth** (1Panel's *网站 → 密码访问*, nginx
  `auth_basic`): one shared user for the whole vhost. It works, but it is the
  browser's native dialog: no styling, no language, and no way to sign out.

Running both means two prompts for one page. Choose one. If the image predates
the login page (`/login` answers 404), the proxy's Basic Auth is the only gate
that exists — enable the access password in the application, then
turn the proxy gate off.

Keep the port published to `127.0.0.1` either way; the proxy is what faces the
internet.

## After a deploy

```sh
curl -fsS http://127.0.0.1:8080/healthz          # {"status":"ok"}
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/login   # 200 when a password is set
docker compose logs --tail 50                    # "database ready", "huntdeck started"
```

The database upgrades itself on start, writing a copy to `backups/` first.

**Rollback**: remove `docker-compose.override.yml` (or point `image:` back) and
`docker compose up -d --pull never`. The previous image is still on the host
until `docker image prune` reclaims it.
After a schema upgrade, also restore a matching pre-upgrade database backup:
an older image cannot safely open the newer schema. Keep the pre-migration
backup and previous image until the upgraded service has been verified.

**Updating a manual installation**: rebuild the same way — `scripts/deploy.sh` or
`docker compose up -d --build` — and the container is replaced; the data volume
is untouched.

## Checking what a host is running

`scripts/deploy.sh --host <ssh-host> --check` asks the instance which build it
is and prints the container's status, without building, restarting or touching
anything:

```
$ scripts/deploy.sh --host prod-1 --check
==> running on prod-1
huntdeck v2.8.1
huntdeck-huntdeck-1 Up About a minute (healthy)
```

The version string is the standard `vMAJOR.MINOR.PATCH` value passed through
`-ldflags -X .../version.Version`. On `main`, `scripts/version.sh` chooses the
next patch after the latest tag. A release tag such as `v2.8.1` remains the
authoritative version. Dirty local builds may add a diagnostic suffix.

With `--expect <version>` it also fails (exit 1) when the host runs something
else, so a scheduled run can tell drift from a deploy that worked:

```
$ scripts/deploy.sh --host prod-1 --check --expect v2.8.1
==> running on prod-1
huntdeck v2.8.1
huntdeck-huntdeck-1 Up 2 seconds (health: starting)
$ echo $?
0
```

### What "healthy" means, and what it does not

The image carries a Docker healthcheck that runs `huntdeck healthcheck`: it
loads the configuration and asks the server's own `/healthz` for 200, inside a
three-second budget, every thirty seconds. It answers one question — is the web
server up and able to serve? — and that is the right question for a container
runtime: a probe that also waited on a poll would restart a working instance
during a slow platform.

Everything else is `huntdeck doctor`'s to report, and it is deliberately not a
liveness probe: the schema, the key, the space, the proxy, the scanner's
headroom, each website login's session, the polls' freshness and the queue's
age. A container can be `healthy` for days while every poll fails; that shows up
in the doctor, in `/api/v1/status` and on `/settings`, not in `docker ps`.

For a cron job, `huntdeck doctor --short` prints only the failures and warnings
and keeps the exit status, so the job stays quiet until there is something to
say. From outside the host, `scripts/watch.sh` does the same job over HTTP and
can alert through a webhook when the instance stops answering at all.

## What keeps script kiddies out

Three layers, each cheap and each visible in the logs:

1. **The edge**: `limit_req` on `POST/GET /login` (12 requests a minute per
   address, burst 5, `429` after that) from
   `/opt/1panel/apps/openresty/openresty/conf/http.d/huntdeck-ratelimit.conf`,
   used by a `location = /login` block in the site's proxy config. Scans of
   `/login` cost the scanner, not the owner: the budget is per address.
2. **The app**: the access-password login counts wrong passwords per
   client address (8 per 10 minutes), and separately across all addresses
(20 per minute) so a distributed spray — or a proxy hiding everyone behind
one address — slows to a crawl without locking the owner out for long.
   `HUNTDECK_CLIENT_IP_HEADER=X-Real-IP` makes the per-address count see the
   real client behind 1Panel's proxy.
3. **The app's own guards**: the API and every export answer `401` (API) or a
   `303` to the login page (the page exports) without a session
   (`/api/v1/*`, `/api/v1/openapi.json`), `/healthz` is the only unauthenticated
   route, `hostGuard` refuses unknown Host headers (`421`), and every response
   carries CSP (no inline script without a nonce), `X-Frame-Options: DENY`,
   `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` and HSTS.

### What to do about the panel

1Panel's own entrance (`ops.<domain>`) is a louder target than HuntDeck: keep
it on a non-default path, with a long password and 2FA, and restrict it to
your addresses in 1Panel → 面板设置 → 安全入口 / IP 白名单. Nothing in
HuntDeck can protect it for you.

### Checking it still holds

```sh
# 401 without a session, and only /healthz answers openly
curl -s -o /dev/null -w '%{http_code}\n' https://<host>/api/v1/status   # 401
curl -s -o /dev/null -w '%{http_code}\n' https://<host>/healthz         # 200

# guesses start failing at the edge after a handful
for i in $(seq 1 8); do curl -s -o /dev/null -w '%{http_code} ' -X POST -d 'password=x' https://<host>/login; done
```

### One command afterwards

`scripts/smoke.sh` checks a running instance the way a user meets it — health,
the login gate, **that every export is closed without a session** (the API
answers `401`, the page exports redirect), the API behind a session, the
pages, and the MCP server — and exits non-zero on the first thing that is
wrong:

```sh
scripts/smoke.sh --url http://127.0.0.1:8080 --mcp bin/huntdeck-mcp
# For a check outside the deployment host, supply a private session file:
scripts/smoke.sh --url https://huntdeck.example --cookie-file /private/session.cookies
```

`--backups DIR` adds one more check: a `huntdeck-backup-*.tar.gz` in `DIR`
newer than 30 hours. `scripts/deploy.sh` passes it when the host has that
directory, so a scheduler that quietly stopped — the failure nobody notices —
turns the next deploy red.

It prints one line per check (`ok` / `FAIL`), never the password. With
`--json` it prints a single object instead — `{"ok":…,"failed":…,"checks":[…]}` —
for a monitor to read, and still exits non-zero when anything failed. An
instance that doesn't answer at all is reported as failed checks, not as a
crash.

`scripts/deploy.sh` runs it for you at the end, on the host, with the instance's
own password read there (it never travels through the deploy): a deploy that
leaves a page or an API route broken exits non-zero instead of reporting
success. If ssh itself drops mid-run (exit 255, a flaky link rather than a
failing check), it runs the checks once more before giving up.

### Watching it from outside

The app's own channels can't tell you the app is down. `scripts/watch.sh` runs
the smoke checks from anywhere and alerts when the state changes — down once,
and again when it recovers (no repeats while it stays up or down):

```sh
# one run, cron-friendly: exit 0 healthy, 1 not
scripts/watch.sh --url https://huntdeck.example --cookie-file /private/session.cookies \
  --alert-webhook https://hooks.example/…

# keep watching in the foreground (every 5 minutes)
scripts/watch.sh --url https://huntdeck.example --cookie-file /private/session.cookies --every 300 \
  --alert-bark DEVICE_KEY --alert-serverchan SCT…
```

Targets: a webhook (`{text, content}` JSON, so Slack and Discord both read it),
Bark (with `HD_ALERT_BARK_SERVER` for a self-hosted one), or ServerChan. State
lives in `$TMPDIR/huntdeck-watch.state`, so a cron run every few minutes knows
whether it already told you.

`--backups DIR` (or `HD_ALERT_BACKUPS`) folds the backup check in: a stale or
missing archive alerts, and it is worded "needs attention" rather than "is
down" — the app is up, something else isn't.

`--alert-after N` waits for N bad runs in a row before saying anything, which
keeps a restart or a one-minute network blip from paging you; the recovery
message only arrives if a page was sent. `--alert-every N` then repeats the
warning every N bad runs while it stays down, so a long outage isn't forgotten
after its first message. `--state FILE` (or `HD_WATCH_STATE`) keeps the memory
elsewhere: one file per watched instance when a host watches several.

Cron example on the host itself:

```
*/5 * * * * cd /opt/huntdeck && scripts/watch.sh --url http://127.0.0.1:8080 >/var/log/huntdeck-watch.log 2>&1
```

## Backing it up

`huntdeck backup` writes one file holding what a restore needs: a **consistent**
copy of the database (`VACUUM INTO`, safe while the app runs), the key that
decrypts credentials saved in Settings, and the platform sessions
(`--no-sessions` leaves those out; they are live logins, so treat the file as
secret either way):

```sh
docker compose exec huntdeck /huntdeck backup --to /data/backups/manual.tar.gz
docker compose exec huntdeck /huntdeck backup          # names it itself
```

The archive holds `manifest.json` (version, time, whether sessions are in,
and what the snapshot holds: programs, scope entries, changes and polls),
`huntdeck.db`, `secret.key` when there is one, and `sessions/`. It needs no
stopped container, unlike the volume tarball above. `--keep N` deletes older
`huntdeck-backup-*.tar.gz` beside the new file, keeping the newest N.

Restoring is the other way: **stop the container first**, then

```sh
docker compose stop
docker compose run --rm huntdeck /huntdeck restore --from /data/backups/manual.tar.gz --force
docker compose start
```

Every restore also checks the database against those counts and refuses an
archive whose manifest and contents disagree — damage that would otherwise
surface only when the backup is needed.

`--force` is needed when a database is already there (a fresh directory needs
none). Two things are refused rather than half-done: a database whose schema
is **newer** than the binary's migrations (use a build at least as new as the
backup), and an archive holding no `huntdeck.db`. Files are unpacked into a
staging directory first and moved into place with the database last, so a
failed restore leaves the old one untouched. `--no-sessions` restores without
the platform logins, which means signing in to each platform again.

In the container the root filesystem is read-only: give `--data` a path under
`/data` (the volume), and the directory is created when missing.

`--dry-run` unpacks to a staging directory, reports the archive's schema version
and whether it carries the sessions, and writes nothing — the way to check a
backup before stopping the app.

### Automatic backups (1Panel's scheduler)

1Panel owns the schedule, the retention and the off-host upload; HuntDeck
supplies the one thing a file copy can't: a consistent snapshot. The script
`scripts/backup.sh` (on the host: `/opt/huntdeck/backup.sh`) asks the app for
one with `huntdeck backup`, then copies the archive to
`/opt/huntdeck/data/backups/`, a directory 1Panel can back up.

In 1Panel: **计划任务 → 创建任务 → Shell 脚本**, daily, running
`/opt/huntdeck/backup.sh`. Then, for an off-host copy, add a
**备份账号** (COS/OSS/S3) and a **文件备份** of `/opt/huntdeck/data/backups`.

A second task, weekly, runs `scripts/verify-backup.sh` (on the host:
`/opt/huntdeck/verify-backup.sh`): it takes the newest archive and runs
`restore --dry-run` against it, so a corrupt backup is found now rather than on
the day it is needed. Its exit code is the report the panel keeps.

Two things worth knowing, both learned the hard way:

- 1Panel's cron spec is **5 fields** (`15 3 * * *`). A 6-field spec is accepted
  by the database but never runs; the panel's own API rejects it outright
  with `expected exactly 5 fields`.
- Copying `/var/lib/docker/volumes/…` directly is a hot copy of a live SQLite
  database: its WAL can be mid-write. That is why the snapshot comes from
  inside the container.

## Performance

What the pages cost and how it was measured: [performance.md](performance.md).
`scripts/bench.sh` re-measures them on a running instance, and a deploy ends
with one `==> performance` line: `every route inside its budget`, or the routes
that are over it. That report never fails a deploy — jitter on a shared host
should not turn a working release red — so a red route there is a signal to run
`bench.sh --check` yourself. The same step writes one record per deploy to
`perf/` beside the compose file (the last ten are kept), so two releases can be
compared file against file instead of from memory.

## Compression

The vhost compresses text at the edge
(`/opt/1panel/www/sites/huntdeck/proxy/gzip.conf`): HTML, CSS, JS, JSON and
SVG over 1 KB. It matters most where the pages are largest — the Programs
list is 178 KB raw and about 28 KB on the wire.

```sh
curl -s -b jar -H 'Accept-Encoding: gzip' -o /dev/null -w '%{size_download}\n' \
  https://huntdeck.example/programs     # ~28k with gzip, 178k without
```

The file sits beside the site's `root.conf` (1Panel's proxy include), so it
applies to this site only; delete it and reload openresty to turn it off.

## Reaching the host when SSH is gone (learned the hard way)

A command of mine ran `rm -f /dev/null` on the production host. The device node
went away, and with it every process that redirects to it: sshd refused new
sessions (`kex_exchange_identification: Connection reset`), and the TAT agent
could not start a task (`START_FAILED`). The container kept serving — it was
already running — so the site stayed at 200 while the host was unreachable.

What worked, in order:

1. **`tccli lighthouse DescribeInstances`** — the box is a Lighthouse instance,
   not a CVM; `cvm DescribeInstances` returns nothing. Instance id, public IP
   and name came from there.
2. **`tccli tat RunCommand`** — the API is reachable (a first attempt returned a
   WAF HTML page; a retry worked), but the task came back `START_FAILED`
   because the agent needs `/dev/null` too.
3. **`tccli lighthouse RebootInstances --InstanceIds '["lhins-…"]'`** — this is
   what fixed it: `/dev` is devtmpfs, so the node is recreated at boot. The site
   was down for under a minute, came back 200, and `doctor` reported schema,
   integrity, foreign keys and freshness all ok.

The rule that follows: never put `rm` in the same line as a `/dev/...` path, and
keep the instance id written down somewhere that does not need the host.


| `docker build` spends 30 s then fails on the base image | The binary layer needs `ghcr.io/mdpsec/huntdeck:latest` (or whatever `--base` names) to be on the host. `deploy.sh` checks first, tries a pull, and otherwise says what to do: pull it, or `--base <an image the host already has>` |

## The gates, and how each one fails

A check that cannot fail is worse than no check: it turns "nobody looked" into
"all clear". Three of these were exactly that until 2026-11-19, so each is
listed with the way it goes red, and the way it was proved.

| Gate | Fails when | Proved by |
|---|---|---|
| `make check` | gofmt, vet, a test, govulncheck or i18n lint fails | the suite itself |
| `scripts/smoke.sh` | a route answers with the wrong status, or a page answers 200 without its own `data-page` (a login page for every route, an empty shell) | a marker typo, and the Linux SIGPIPE bug it exposed |
| `scripts/bench.sh --check` | a route is slower than its budget, or does not answer at all | run against a stopped instance: `26 route(s) did not answer` |
| `scripts/deploy.sh` | polls remain active, the authenticated status/full database census cannot be verified, the container does not run the built version, healthz fails, or smoke fails | `deploy-idle-gate.py` runs both real script paths and proves refusal before `compose up`; gates.sh also checks --expect v0.0.0 |
| `huntdeck doctor` | the data directory is unwritable, integrity or foreign keys fail, a backup is stale, the proxy is unreachable, polls or the queue are stale | `FAIL` lines and a non-zero exit |
| `scripts/verify-backup.sh` | a backup does not open, or its counts differ from the live database | a truncated archive |
| `TestAPIRoutesAreDeclaredOnce` | an API route is registered on the mux instead of in `apiRoutes` | a one-line rogue route |
| `TestAPIDocMentionsEveryRoute` | `docs/api.md` misses a served route | the token endpoints, before their section existed |
| `TestEverySmokeMarkerIsItsOwnPage` | a page stops carrying its `data-page`, or two pages share one | this test |
| `huntdeck backtest` | nothing: it reports how many cuts exist and what they show | by design |

- **`scripts/restore-drill.sh`** — exercises the recovery path itself: backs up
  the live database, restores it into a scratch directory, runs `doctor` on the
  copy, compares its counts with the live one, and removes both. `verify-backup.sh`
  only reads the archive; this writes a database and proves it opens. Run it after
  a schema change, and once a quarter otherwise.

Two of the shell gates are proved on every `make check`: `make gates` points
`bench --check` at a closed port and `smoke` at a server that answers 200 to
everything with no HuntDeck markup, and insists both say so. A gate that
passes those two is no longer a guess.

Rule for anything new: write down the way it fails, and make it fail once on
purpose before trusting it.
