# Application settings

Start HuntDeck and configure it from the product. A normal installation needs
no `.env` file, and saved feature settings remain in the data volume across
restarts and upgrades.

| What you want to do | Where to do it |
|---|---|
| Connect a bounty platform | Sync & accounts › Account connections: choose a connection method, enter its details, then save and connect |
| Connect 1Password for platform credentials | Sync & accounts › Account connections › 1Password |
| Set the access password and allowed hostnames | System › Application & security › Access & security |
| Choose the default language | System › Application & security › Application preferences |
| Choose the display time zone | System › Preferences › Appearance & time zone |
| Configure the platform proxy | Sync & accounts › Account connections › Proxy and login browser |
| Choose browser behavior | System › Application & security › Login browser |
| Configure policy extraction | Integrations › AI policy extraction |
| Connect the scanner, decision service or report library | Their integration settings |
| Configure notifications | System › Notifications |
| Set up the catch-all inbox | Email › HuntMail › Setup |
| Change sync frequency or pause a platform | Sync & accounts › Polling schedule |

A blank saved-secret input keeps the existing value. Replacing it changes the
stored value; an explicit clear or disconnect removes it. Configuration saved
in the application never falls back to an old environment value. The page
separates saved settings, settings waiting to apply, and a connection that has
actually been used. Applying client settings waits for active synchronization
rather than requiring the user to restart a container.

The Accounts page updates its sidebar, details and counts when a sync finishes
or you return to the tab. It keeps unsaved edits. After a restart, **Last sync
OK** shows the latest successful quick or full sync within 24 hours, provided
it started after the relevant settings changed. The credential row shows the
sync time while the connection awaits its next check. **Connected** requires
live evidence. For 1Password, **Ready** means the client loaded without reported
startup errors. **Test connection** checks current vault access on demand.

Account and feature values live in the encrypted `app_settings` table. Existing
notification connection JSON is also encrypted. Display time zone and polling
retain their existing preference records. The encryption key is `secret.key`
in the data directory; passwords, tokens, webhook addresses and authenticator
secrets are not returned to forms. Seeds exclude this configuration. Back up the
whole data volume, including its key, before changing versions.

## Upgrading an existing installation

The first start imports the old encrypted `env.*` settings and legacy environment
values once. Existing saved values, including explicit clears, take precedence.
Legacy files and aliases are resolved without discarding read errors. Settings
and the completion marker commit together, and old overlay rows are removed.
Subsequent starts, saves and resets use application storage and product defaults.
Editing an old environment variable no longer changes a configured feature.

The migration keeps existing polling preferences and the login browser's
previous effective time zone. Existing account sessions are retained. Missing
or unreadable encryption keys do not silently select another credential or
remove the access password: restore the matching data/key backup before retrying.

After verifying the migrated installation, remove its legacy feature entries
from the deployment environment and recreate it only once current polls are
idle. Deployment checks use private session files generated from the stored
access configuration, so removing the environment password does not disable
health checks or require copying the password into scripts. See
[deployment](deploy.md) for the upgrade and verification workflow.

## Deployment inputs

Only process locations and the read-only deployment boundary remain bootstrap
inputs: `HUNTDECK_DATA_DIR`, `HUNTDECK_LISTEN`, `HUNTDECK_READ_ONLY`,
`HUNTDECK_CHROME`, and `HUNTDECK_NOVNC_DIR`. Compose also accepts
`HUNTDECK_PUBLISH` and `HUNTDECK_DATA_PATH` for host port and volume placement.
The defaults work without a configuration file; [.env.example](../.env.example)
is only a deployment reference. These inputs can use `NAME_FILE` where needed.

## Legacy import reference

The names below identify values accepted during the one-time migration. They
are not a second configuration source after initialization. Use the feature pages
above for routine configuration; do not put new account credentials in `.env`.

| Variable | Default | Purpose |
|---|---|---|
| `HUNTDECK_LISTEN` | `0.0.0.0:8080` | HTTP listen address inside the container |
| `HUNTDECK_DATA_DIR` | `/data` | Database and backups |
| `HUNTDECK_ALLOWED_HOSTS` | — | Extra hostnames you open HuntDeck by, comma-separated (IPs and `localhost` always work) |
| `HUNTDECK_EXCHANGE_RATES` | `true` | Show earnings paid in other currencies in US dollars, each payment at its award day's rate: HuntDeck reads the European Central Bank's reference rates (`www.ecb.europa.eu`, no account or key) only when you have such earnings, about once a day, plus once the history back to 1999 if a payment is older than 90 days. `false` reads nothing and keeps each currency's total apart |
| `HUNTDECK_CLIENT_IP_HEADER` | — | Behind a reverse proxy, the header carrying the visitor's address, so login budgets and rate limits count per person instead of per proxy: `X-Real-IP` (nginx, 1Panel), `CF-Connecting-IP` (Cloudflare). Unset when nothing proxies HuntDeck |
| `HUNTDECK_SEED_URL` | the public starter seed | Where a new install downloads its starter seed on its first start, once, into an empty database (see [seeds](seeds.md)); `off` to start empty. An https URL, with its SHA-256 at the same URL plus `.sha256` |
| `HUNTDECK_SOURCES` | — | Platforms HuntDeck has no client for, as custom sources: `name=location` pairs separated by spaces, each location an absolute file path or an http(s) address of a JSON document your own script writes (see [custom sources](custom-sources.md)). Polled like a platform under that name; refused on a read-only copy |
| `HUNTDECK_SOURCES_INTERVAL` | `1h` | How often each custom source is read in full; new programs every quarter of that |
| `HUNTDECK_TIMEZONE` | `America/New_York` | Time zone the UI and CLI show dates and times in (an IANA name such as `Australia/Brisbane` or `UTC`), until you pick one in Settings |
| `HUNTDECK_LANGUAGE` | `auto` | The interface language when a visitor hasn't picked one: `auto` (the browser's `Accept-Language`), `en`, or any language with a catalog such as `zh`. Each visitor's choice in the sidebar's switcher wins over it |
| `HUNTDECK_PASSWORD` | — | Ask for this password before showing anything (the login page): one password for the whole install, still no user accounts. At least 8 characters; changing it signs every browser out. Put it behind TLS in front of HuntDeck — it travels in a cookie, not in the clear page |
| `HUNTDECK_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |
| `HUNTDECK_LOG_FORMAT` | `text` | `text` or `json` |
| `HUNTDECK_PROXY` | — | Proxy for all platform traffic, e.g. Burp on your machine: `http://host.docker.internal:8080` (on Linux, add `extra_hosts: ["host.docker.internal:host-gateway"]` to the compose service; `127.0.0.1` inside the container is HuntDeck itself): every platform's requests, custom sources read over http(s), and the login browser (one Chrome, used by every platform's login). With any platform login set it must be `http://` (`socks5://` works for API tokens only); it may carry credentials (`http://user:password@host:port`). Notifications and the starter seed download don't use it |
| `HUNTDECK_1PASSWORD_PROVIDER` | `service_account` | `service_account` (official pure-Go SDK, works in one container on any plan) or `connect` (self-hosted 1Password Connect server) |
| `HUNTDECK_1PASSWORD_TOKEN` | — | Read-only Service Account token (`ops_…`) scoped to your HuntDeck vault, or Connect bearer token |
| `HUNTDECK_1PASSWORD_URL` | — | Connect server address (Connect mode only, e.g. `https://connect.example.com`) |
| `HUNTDECK_1PASSWORD_VAULT` | — | Optional default vault name or ID to pre-select when binding platform accounts |
| `HUNTDECK_1PASSWORD_ENVIRONMENT` | — | Optional 1Password Environment name or ID (`service_account` mode only) for automatic fallback of unset allow-listed platform and integration fields |
| `HUNTDECK_1PASSWORD_CREDS_VAULT` | — | Optional dedicated writable vault name or ID for synced program test credentials; falls back to `HUNTDECK_1PASSWORD_VAULT` |
| `HUNTDECK_1PASSWORD_AUTO_SYNC_CREDS` | `false` | Automatically save newly claimed or rotated program test credentials to 1Password (requires write permission on the target vault) |
| `HUNTDECK_1PASSWORD_PROXY` | — | Optional HTTP(S) or SOCKS5 proxy for 1Password Connect requests |
| `H1_USERNAME`, `H1_TOKEN` | — | HackerOne API credentials ([create a token](https://hackerone.com/settings/api_token/edit)); they also read your own reports (Reports, Analytics) |
| `H1_EMAIL`, `H1_PASSWORD`, `H1_TOTP_SECRET` | — | Optional HackerOne website login (Chrome, like Intigriti's), for private programs' stats and pending invitations, which HuntDeck lists and can accept. `H1_OTP` is read as `H1_TOTP_SECRET` too |
| `H1_FULL_INTERVAL` | `6h` | Refresh every program's scope (`0` disables) |
| `H1_QUICK_INTERVAL` | `15m` | List programs and fetch new ones only (`0` disables) |
| `H1_RATE` | `5` | Requests per second (HackerOne allows 10) |
| `H1_CONCURRENCY` | `4` | Parallel scope fetches |
| `H1_AUTO_ACCEPT` | `false` | Accept HackerOne invitations by themselves: a few minutes after a poll finds one, HuntDeck accepts it (as **Accept** does), refreshes the program and asks for its test credentials, reading them again an hour later if they're on their way. Ignored programs are skipped; one the platform refuses is tried again after 6 hours. Off: you accept them yourself (needs the website login) |
| `BC_EMAIL`, `BC_PASSWORD` | — | Bugcrowd login, for private programs and pending invitations (listed with their scope, and accepted from HuntDeck). It runs in the login browser (a Bugcrowd tab in Sync & accounts › Login sessions), ticking Okta's "remember me" boxes; the session is saved in the data directory, and HuntDeck signs in again by itself when it ends; it also reads your own reports (Reports, Analytics) |
| `BC_TOTP_SECRET` | — | Bugcrowd authenticator setup key, `otpauth://totp/` URI, or [1Password binding](1password.md#bugcrowd-sign-in). A reference with `?attribute=otp` or `?attribute=totp` retrieves the current code at verification time. |
| `BC_SESSION` | — | Alternative to a password: the `_bugcrowd_session` cookie from your browser (lasts about 14 days) |
| `BC_PUBLIC_ONLY` | `false` | Poll Bugcrowd's public programs without credentials |
| `BC_FULL_INTERVAL` | `6h` | Refresh every Bugcrowd program's scope (`0` disables) |
| `BC_QUICK_INTERVAL` | `30m` | List Bugcrowd programs and fetch new ones only (`0` disables) |
| `BC_RATE` | `1` | Bugcrowd requests per second (its WAF blocks faster clients for hours) |
| `BC_CONCURRENCY` | `2` | Parallel Bugcrowd scope fetches |
| `BC_AUTO_ACCEPT` | `false` | Accept Bugcrowd invitations by themselves: a few minutes after a poll finds one, HuntDeck accepts it (as **Accept** does), refreshes the program and asks for its test credentials, reading them again an hour later if they're on their way. Ignored programs are skipped; one the platform refuses is tried again after 6 hours. Off: you accept them yourself (needs the login) |
| `IT_TOKEN` | — | Intigriti personal access token |
| `IT_FULL_INTERVAL`, `IT_QUICK_INTERVAL` | `6h`, `15m` | Intigriti polling (`0` disables) |
| `IT_RATE`, `IT_CONCURRENCY` | `2`, `2` | Intigriti request rate and parallel fetches |
| `IT_AUTO_ACCEPT` | `false` | Accept Intigriti invitations by themselves: a few minutes after a poll finds one, HuntDeck accepts it (as **Accept** does), refreshes the program and asks for its test credentials, reading them again an hour later if they're on their way. Ignored programs are skipped; one the platform refuses is tried again after 6 hours. Off: you accept them yourself (needs the web login) |
| `IT_EMAIL`, `IT_PASSWORD`, `IT_TOTP_SECRET` | — | Optional Intigriti web login, for what the API lacks (hunters, response times, payouts, updates, the brief's out-of-scope, severity and FAQ sections, test credentials, terms and collaboration, and which invitations you haven't accepted yet). It runs as a browser sync, once a day by default (Sync & accounts › Polling schedule, the browser sync under Intigriti). The first login runs a windowed Chrome; use a residential `HUNTDECK_PROXY`, as the login page scores visitors with reCAPTCHA. The session is saved in the data directory (`sessions/`, owner-only), so restarts don't log in again; changing `IT_EMAIL` clears it, and the new account signs in afresh. `IT_TOKEN` must be the same account's. Quote values containing `#` or `$` in single quotes; it is also what reads your own reports (Reports, Analytics) |
| `HUNTDECK_CHROME` | on `PATH` | The Chrome or Chromium for that login (the image includes Google Chrome; Chromium when built for arm64) |
| `HUNTDECK_CHROME_TIMEZONE` | `HUNTDECK_TIMEZONE` | The browser's clock: match it to the proxy's country |
| `HUNTDECK_CHROME_HEADLESS` | `false` | Run the browser without a window (login pages trust that less) |
| `HUNTDECK_CHROME_1PASSWORD_EXT` | `false` | Enable the pre-installed 1Password Chrome extension in Sync & accounts › Login sessions for autofill and Passkey sign-ins |

### The login browser and its sandbox

The login browser runs **without Chrome's sandbox** inside the container: measured on this
image, Chrome aborts (exit 134) when it is on, because a container without user
namespaces cannot give the renderer the privileges it needs. That is a real
blast-radius decision, so know it: a renderer bug runs with the same user that
can read `/data` — the database, `secret.key`, and every platform session.

What limits it: the container is non-root with `cap_drop: ALL` and a read-only
root filesystem; the profile directory (`<data>/chrome/browser`) is created
`0700`; the browser only ever opens the platforms' own login pages, and the
proxy is the same one API calls use. If you run HuntDeck in a setup that does
provide user namespaces, give the browser its sandbox back by adding
`--no-sandbox`'s opposite to your deployment (Chrome has no flag for that: it is
on unless passed).
| `HUNTDECK_VNC` | on-demand | Show the login browser (one Chrome, a tab per platform) live in Sync & accounts › Login sessions and at `/novnc/` (noVNC, in the image), to see a login or finish one by hand. Unset (default): starts `x11vnc` on demand only while watching; `true`: keeps one persistent display for the whole run; `false`: disables live viewing completely. Loopback-only, over HuntDeck's TLS/auth session |
| `HUNTDECK_NOVNC_DIR` | `/usr/share/novnc` (the image's) | Where the noVNC client for `HUNTDECK_VNC` is served from; only needed outside the image |
| `HUNTDECK_PUBLIC_URL` | — | Where a **read-only** copy is published, such as `https://huntdeck.example`: with it the copy may be indexed, and its pages carry canonical links, a sitemap and link previews. A full install is never indexed |
| `HUNTDECK_FEEDBACK_EMAIL` | — | Where the UI's "Send feedback" links mail to; unset hides them |
| `HUNTDECK_AI_BASE_URL`, `HUNTDECK_AI_MODEL` | — | An OpenAI-compatible endpoint and model for optional AI features (`https://api.deepseek.com/v1` with `deepseek-chat`, an Azure OpenAI base, a local vLLM or Ollama). Set both or neither: with neither, every page works exactly as it does without AI. `huntdeck ai-check` verifies them, and `huntdeck ai-extract` asks the model to read each program's policy and caches what it finds by the policy's hash — the program page then shows those rules beside the ones quoted from the policy, marked as a paraphrase |
| `HUNTDECK_AI_KEY` | — | The endpoint's API key. Prompted for a local model with no key, leave it unset |
| `HUNTDECK_X_ACCOUNT` | — | An X account to follow for news (e.g. `huntdeck`): a read-only copy links to it and its link previews name it |
| `HUNTDECK_REPO_URL` | the project's | HuntDeck's source repository as the UI links it, for a fork that would rather point home |
| `HUNTDECK_TURNSTILE_SITEKEY` | — | Optional Cloudflare Turnstile site key (e.g. `0x4AAAAAAA…`) in pre-clearance mode, for a **read-only** copy whose API sits behind a Cloudflare challenge. Empty leaves Turnstile off |
| `YWH_EMAIL`, `YWH_PASSWORD` | — | YesWeHack login. It runs in the login browser (a YesWeHack tab in Sync & accounts › Login sessions); HuntDeck takes the web app's token, saves it in the data directory and renews it as the web app does, signing in again only when it can't; it also reads your own reports (Reports, Analytics) |
| `YWH_TOTP_SECRET` | — | Base32 secret of your YesWeHack authenticator app (if 2FA is on) |
| `YWH_TOKEN` | — | Alternative: a bearer token from your browser (expires within hours); also reads your own reports (Reports, Analytics) |
| `YWH_PUBLIC_ONLY` | `false` | Poll YesWeHack's public programs without an account |
| `YWH_FULL_INTERVAL`, `YWH_QUICK_INTERVAL` | `6h`, `30m` | YesWeHack polling (`0` disables) |
| `YWH_RATE`, `YWH_CONCURRENCY` | `2`, `2` | YesWeHack request rate and parallel fetches |
| `VB_ACCOUNT`, `VB_PASSWORD` | — | VulBox (漏洞盒子) login (username, phone or email). Runs in the login browser (Sync & accounts › Login sessions); because fresh logins often require an image CAPTCHA, enable `HUNTDECK_VNC=true` to complete it interactively. Also reads your own CNY reports (Reports, Analytics) and pending invitations |
| `VB_TOTP_SECRET` | — | Base32 secret of your VulBox 6-digit MFA authenticator app (if 2FA is on) |
| `VB_SESSION` | — | Alternative to a browser login: the `vulbox_token` cookie (or `Bearer` token / `Cookie` header) copied from your browser. Reusing an existing browser token avoids single-session eviction (`code: 401004`) |
| `VB_AUTO_JOIN` | `true` | Automatically confirm/join eligible VulBox projects and sign participation agreements so scope unlocks. Projects requiring a cash deposit (`take_margin`) or entry ticket (`use_ticket`) are never auto-joined |
| `VB_PUBLIC_ONLY` | `false` | Poll VulBox's public projects without an account |
| `VB_FULL_INTERVAL`, `VB_QUICK_INTERVAL` | `6h`, `30m` | VulBox polling (`0` disables) |
| `VB_RATE`, `VB_CONCURRENCY` | `1`, `2` | VulBox request rate (`0.1`–`5`) and parallel scope fetches (`1`–`4`) |
| `IH_API_KEY` | — | IssueHunt User API key from `issuehunt.io` › Preferences › API (or a Bearer JWT). Also reads your own JPY reports (Reports, Analytics) and approved private/application programs |
| `IH_PUBLIC_ONLY` | `false` | Poll IssueHunt's public programs without an API key |
| `IH_FULL_INTERVAL`, `IH_QUICK_INTERVAL` | `6h`, `30m` | IssueHunt polling (`0` disables) |
| `IH_RATE`, `IH_CONCURRENCY` | `1.5`, `2` | IssueHunt request rate (`0.1`–`5`) and parallel scope fetches (`1`–`4`) |
| `GBF_EMAIL`, `GBF_PASSWORD` | — | GObugfree Keycloak login (`id.gobugfree.com`), run in the login browser. Also reads private engagements, pending invitations and your own reports (Reports, Analytics) |
| `GBF_TOTP_SECRET` | — | Base32 secret of your GObugfree 6-digit MFA authenticator app (if 2FA is on) |
| `GBF_TOKEN` | — | Alternative to a browser login: a Bearer JWT, OAuth `refresh_token` (`client_id=agent`), or `session=<cookie>` copied from your browser |
| `GBF_PUBLIC_ONLY` | `false` | Poll GObugfree's public engagements without an account |
| `GBF_FULL_INTERVAL`, `GBF_QUICK_INTERVAL` | `6h`, `30m` | GObugfree polling (`0` disables) |
| `GBF_RATE`, `GBF_CONCURRENCY` | `1.5`, `2` | GObugfree request rate (`0.1`–`5`) and parallel scope fetches (`1`–`4`) |
| `INS_EMAIL`, `INS_PASSWORD` | — | Inspectiv login (`app.inspectiv.com`), run in the login browser (enable `HUNTDECK_VNC=true` if a reCAPTCHA challenge appears). Also reads private programs and your own USD reports (Reports, Analytics) |
| `INS_TOKEN` | — | Alternative to a browser login: the 40-hex DRF API token from your browser (`localStorage.getItem("inspectiv")`), as 40 hex digits or `Token <hex>` |
| `INS_FULL_INTERVAL`, `INS_QUICK_INTERVAL` | `6h`, `30m` | Inspectiv polling (`0` disables) |
| `INS_RATE`, `INS_CONCURRENCY` | `1.5`, `2` | Inspectiv request rate (`0.1`–`5`) and parallel scope fetches (`1`–`4`) |
| `CB_EMAIL`, `CB_PASSWORD` | — | CyberBay login (`community.cyberbay.tech`), email or `+<country>-<phone>`, run in the login browser (open Sync & accounts › Login sessions to solve any reCAPTCHA live). Also reads invited programs, program stats, standing, and your own reports (Reports, Analytics) |
| `CB_TOTP_SECRET` | — | Base32 secret of your CyberBay 2FA authenticator app (if 2FA is on) |
| `CB_TOKEN` | — | Alternative to a browser login: `accessToken` (raw or `Bearer <tok>`) or `Cookie` header copied from your browser |
| `CB_FULL_INTERVAL`, `CB_QUICK_INTERVAL` | `6h`, `30m` | CyberBay polling (`0` disables) |
| `CB_RATE`, `CB_CONCURRENCY` | `1.5`, `2` | CyberBay request rate (`0.1`–`5`) and parallel scope fetches (`1`–`4`) |
| `HUNTMAIL_URL`, `HUNTMAIL_API_KEY` | — | Your [HuntMail](https://github.com/mdpsec/huntmail) inbox, for the Email page and each program's Email tab: the address with its base path and the API key, as HuntMail's setup printed them (`https://<worker>.<subdomain>.workers.dev/<base path>`), or as HuntDeck saved them when it set HuntMail up (Email › HuntMail › Setup). Both or neither; the address is kept secret like the key, since its path is one. HuntDeck reads it from the server only, straight to Cloudflare (not through `HUNTDECK_PROXY`), when you open a page that shows mail |
| `HUNTMAIL_DOMAINS` | HuntMail's | Domains to make new addresses on, comma-separated (`example.com, example.net`); empty: the ones HuntMail was set up for, the busiest first |

**Setting HuntMail up from HuntDeck** (Email › HuntMail › Setup)
needs a domain on Cloudflare and an API token with: Account › Workers
Scripts: Edit, Account › D1: Edit, Account › Account Settings: Read,
Zone › Zone: Read, Zone › Zone Settings: Edit and Zone › Email Routing
Rules: Edit. HuntDeck uses it for that run only and never stores it; the
address and key it saves are the two variables above.


For a legacy `.env` that has not yet been imported, wrap any value containing `$` in single quotes
(`BC_PASSWORD='pa$$word#1'`): docker compose and shells otherwise treat `$` as
a variable and silently change the value. Plain `docker run --env-file` is
different: it keeps quotes as part of the value, so there either leave the
value unquoted or put it in a file and use `BC_PASSWORD_FILE`.

## GObugfree session storage

After a verified login or successful grant rotation, HuntDeck seals the
renewable OAuth pair and its deadlines under the installation key in
`sessions/gobugfree-oauth.enc`. The file is bound to the configured account
and token source. Switching accounts or explicitly disconnecting invalidates
it. Revoked grants are discarded. The platform may still require an
interactive sign-in when the grant expires. A working encrypted session
does not imply that a copied browser cookie is valid.

Local report readers use saved reports. Neither the report API, CLI nor
MCP exports the grant. Protect the sessions directory and backups along
with the database and key.

## Data and backups

Data lives in the `/data` volume (`huntdeck.db` plus pre-upgrade backups in
`backups/`). The container runs as a non-root user (UID 65532). If you
bind-mount a host directory instead of using a named volume, make it writable
by that UID. HuntDeck backs the database up before every schema upgrade.

## Plain Docker

Without Compose:

```sh
docker build -t huntdeck .
docker run -d --name huntdeck --init \
  -p 127.0.0.1:8080:8080 \
  -v huntdeck-data:/data \
  --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \
  huntdeck
```

Give the container its own network (the default), not `--network host`: the
Intigriti login's Chrome drops its requests whenever the host's network
interfaces change, which on a busy Docker host is constantly.

## How polling stays polite

HackerOne has no "what changed since" query, so a full poll costs one request
per program (about 600 for a typical account). Scope is read from the program
endpoint (600 requests/minute). The `structured_scopes` endpoint has been
limited to 50/minute since June 2026, so it is used only for the roughly 1% of
programs whose scope exceeds the 850 entries the program endpoint returns.
Those few programs (some list thousands of assets) are what make a full poll
take several minutes.

HackerOne's disclosed reports come from the official Hacktivity endpoint:
each poll reads only what was disclosed since the last one (usually one
request), and a program's history is fetched once, the first time (about 600
requests for a typical account, spread over that full poll).

Intigriti, YesWeHack and Bugcrowd scope is only downloaded again when the
platform says it changed: Intigriti's program activity feed, YesWeHack's
`last_update_at`, Bugcrowd's brief changelog. Quick polls pick up Intigriti and
YesWeHack changes within 15 minutes. As a safety net, every scope is
downloaded at least once a day anyway. Poll history shows how many were
skipped as unchanged.

Bugcrowd has no API, so HuntDeck reads the JSON the bugcrowd.com web app uses
(see [platforms](platforms.md)). A Bugcrowd full poll costs one small
request per program, plus the full brief only for programs whose brief
changed since the last download (or a day has passed); at 1 request/second
that's about 9 minutes for the ~520 public programs.

HuntDeck paces requests before sending them and honours `429`/`Retry-After`
with bounded retries. Unchanged programs cost one request and no database
writes. A poll that fails partway never marks programs or scope as removed.
If a platform suddenly reports most of your programs gone, or a program's
scope as empty, HuntDeck assumes a platform glitch and removes nothing; the
poll shows as partial with the reason. If it's real, run
`huntdeck poll --platform <name> --force-removals`.

## POJIA

- **HUNTDECK_POJIA_KEY** - a key for cve.pojia.ai, the disclosed-bug-bounty
  library. With one set, a program page shows what the program has
  historically paid for (report count, bounty total, class distribution),
  fetched from POJIA and cached a week.
- **HUNTDECK_POJIA_URL** - its endpoint; https://cve.pojia.ai/mcp by default.


## Scan handoff

- **HUNTDECK_SCAN_URL** - a ScopeSentry instance (its web address).
- **HUNTDECK_SCAN_KEY** - an ssk_ key from that instance, scoped to
  task:write, task:read, node:read, template:read, project:read and project:write.
- **HUNTDECK_SCAN_READ_BATCH** - how many tasks one read-back pass asks the
  scanner about (default 8, 1–100). Its MCP allows about ten calls a minute, so
  eight fits; a self-hosted instance with a higher limit can raise it.

With both set, the Scan page lists the instance's templates and nodes;
turning the handoff on creates one scan task per batch of new in-scope
targets and records each target so a re-poll does not queue it twice.


## Decision model

- **HUNTDECK_JEV_KEY** - a key for typesafe.ai (Jev). With one set, the scan
  handoff asks for a typed judgement before creating tasks: proceed,
  confirm_first, split_smaller or block. Block and confirm stand the handoff
  down. A model that cannot be reached is not a judgement on the batch, so
  the handoff goes ahead on the deterministic checks alone and the failure is
  logged; a model that answers with block, or that answers nothing at all
  while reachable, stops it.
- **HUNTDECK_JEV_MODEL** - jev-latest (default) or jev-preview.
- **HUNTDECK_JEV_URL** - https://api.typesafe.ai unless you proxy it.
- **HUNTDECK_JEV_PROXY** - an HTTP proxy the call leaves through, for a host
  whose direct egress TypeSafe refuses (it answers 451 by region).

It is advisory: the deterministic checks (the memory floor) run first, and a
decision model can only narrow what they allow.

### Decision service providers

Four services answer the same three question types. Three of them speak one
protocol, so only the address and the credentials change; OpenAI has its own body
shape, translated in `internal/jev/openai.go`.

| Provider | Endpoint | Credentials |
|---|---|---|
| `typesafe` (default) | `POST {url}/v1/systemone` | `HUNTDECK_JEV_KEY` |
| `bailian` | `POST {url}` (workspace host) | key + `HUNTDECK_BAILIAN_WORKSPACE_ID` |
| `cloudflare` | `POST {url}/accounts/{id}/ai/run/@cf/cloudflare/clef-flash` | key + `HUNTDECK_CF_ACCOUNT_ID` |
| `openai` | `POST {url}/v1/decisions`, model `gpt-6-luna` | key |

- **HUNTDECK_DECISION_PROVIDER** - which one answers: `typesafe`, `bailian`,
  `cloudflare` or `openai`.
- **HUNTDECK_CF_ACCOUNT_ID** - Cloudflare's account, for `cloudflare`.
- **HUNTDECK_BAILIAN_WORKSPACE_ID** - Bailian's workspace, for `bailian`.

The question ceiling is the smallest documented one, sixteen: a caller cannot send
a request that one provider accepts and another rejects. Without a key a provider
is wired but untested against the live service; the tests check the request and
response shapes each provider documents, including OpenAI's refusal type, which is
an error rather than a zero probability.

## 1Password

HuntDeck can resolve platform credentials, integration secrets, and notification
secrets at runtime from **1Password Vaults** and **1Password Environments**
instead of storing plaintext values in SQLite, and optionally load the
1Password Chrome extension for autofill and Passkey/WebAuthn sign-ins. See
[docs/1password.md](1password.md) for the full guide, 4-step Service Account
wizard, `/1password` hub page, CLI commands, API routes, and MCP tools.

### Why Service Account / Connect instead of push approval

1Password's Agentic Autofill push-approval OAuth protocol (used by partners such
as Muse and Claude) is a closed Business partner program, not open to
self-hosted installs. Service Accounts work across Individual, Family, Teams,
and Business plans inside HuntDeck's single container without an extra daemon.

### Service Account setup (recommended)

1. Create a dedicated vault in 1Password (for example `HuntDeck`) containing
   only the platform accounts you want HuntDeck to read.
2. Issue a **read-only** Service Account token (`ops_…`) scoped strictly to
   that vault.
3. Open **Sync & accounts › Account connections › 1Password**, enter the token (and optional
   default vault), save, and click **Test connection**.
4. Click **Bind from 1Password** on any platform card to pick an item's fields,
   or enter a reference manually using
   `op://<vault>/<item>[/<section>]/<field>[?attribute=otp]` (for example
   `op://HuntDeck/Bugcrowd/password`).

Only encrypted `op://` references are saved in SQLite — never plaintext
platform passwords, TOTP secrets, or tokens.

In addition to all nine platforms, `op://` references work across every
integration and notification channel secret field:

- **Integrations**: `HUNTMAIL_URL`, `HUNTMAIL_API_KEY`, `HUNTDECK_PROXY`,
  `HUNTDECK_AI_KEY`, `HUNTDECK_POJIA_KEY`, `HUNTDECK_SCAN_KEY`,
  `HUNTDECK_JEV_KEY`, and `HUNTDECK_JEV_PROXY`.
- **Notifications**: Discord webhook URL, Telegram bot token, Webhook URL and
  signing secret, Bark device key, and ServerChan SendKey. Notification secrets
  are resolved dynamically right before sending so rotations take effect without
  restarting.
- **Fail-closed proxies**: If `HUNTDECK_PROXY` or `HUNTDECK_JEV_PROXY` fails to
  resolve from 1Password, HuntDeck refuses to silently bypass the proxy over
  direct egress (`HUNTDECK_PROXY` points to `1password-unresolved.invalid:1`;
  `HUNTDECK_JEV_KEY` and `HUNTDECK_JEV_PROXY` are both cleared).
- **CLI parity & doctor**: `ai-check`, `ai-extract`, `audit-texts`, `triage`,
  `scan-handoff`, `scan-reconcile`, and `doctor` resolve `op://` references at
  runtime. `huntdeck doctor` verifies every `op://` reference in both
  `app_settings` and `notify_channels` without printing secret values.

### Environments & test credentials vault

- `HUNTDECK_1PASSWORD_ENVIRONMENT`: Optional 1Password Environment name or ID
  (`service_account` mode only). Unset allow-listed platform and integration
  fields fall back automatically to this Environment; explicit values and
  `op://` references saved in HuntDeck always take precedence.
  `HUNTDECK_PASSWORD`, `HUNTDECK_ALLOWED_HOSTS`, `HUNTDECK_READ_ONLY`, and
  `GroupOnePassword` fields are never read from an Environment.
- `HUNTDECK_1PASSWORD_CREDS_VAULT`: Optional dedicated writable vault name or
  ID for synced program test credentials; falls back to
  `HUNTDECK_1PASSWORD_VAULT` when unset.
- `HUNTDECK_1PASSWORD_AUTO_SYNC_CREDS`: When `true`, newly claimed or rotated
  program test credentials are automatically upserted to 1Password as `LOGIN`
  items (requires write permission on the target vault).

### Writable vault for test credentials & local secret migration

To save held program test credentials to 1Password or migrate locally stored
secrets into 1Password via **Move local secrets to 1Password**, grant your
Service Account or Connect token write permission on a **dedicated** vault.
Updates match deterministically via a `huntdeck:…` tag and preserve custom
fields, Passkeys, and extra websites on existing items. Migration verifies
every newly written `op://` reference resolves cleanly before replacing any
local value in SQLite. If the token is read-only, HuntDeck leaves existing
local values intact and reports HTTP 403.

### 1Password Connect Server

If you already operate a self-hosted 1Password Connect HTTP server, switch
**Provider** to `connect` and supply the server URL (for example
`https://connect.example.com`), bearer token, and optional HTTP(S)/SOCKS5 proxy
(`HUNTDECK_1PASSWORD_PROXY`).

### Login browser extension (Passkey / WebAuthn)

Enable `HUNTDECK_CHROME_1PASSWORD_EXT` in **System › Application & security › Login
browser** to activate the pre-installed 1Password Chrome extension in
**Sync & accounts › Login sessions** for autofill and Passkey sign-ins. It is off by default
(HuntDeck launches Chrome with `--disable-extensions`) so no unexpected outbound
calls happen until you opt in.

Unlocking the extension persists its state inside `/data/chrome/browser`. Use a
dedicated minimal-privilege 1Password account and vault for the login browser.

### Security contracts

- `HUNTDECK_PASSWORD` never accepts `op://` references so the access gate stays
  self-contained even if 1Password is unreachable.
- Read-only installs (`HUNTDECK_READ_ONLY`) refuse 1Password integration and
  browser extensions.
- Per-platform lookup failures are isolated so one broken `op://` binding never
  prevents the rest of HuntDeck from starting or polling other platforms.
