# HuntDeck

**Every bug bounty program you can see, in one place, and what changed.**

HuntDeck is a self-hosted scope tracker for bug bounty hunters. It pulls your
programs from **HackerOne, Bugcrowd, Intigriti and YesWeHack** with your own
credentials, **private invites included**, keeps their scope and its history
in a local database, and tells you where the fresh attack surface is. One
Docker container, no account, no cloud: your private program data never
leaves your machine (HuntMail, if you use it, runs on your own Cloudflare
account).

**[See it live: HuntDeck Public at huntdeck.io →](https://huntdeck.io)**

HuntDeck Public is a hosted, read-only HuntDeck with **public programs
only** (about 1,300 across the four platforms), refreshed about twice a
day. It has no private programs and no one's account behind it; your own
copy adds yours.

## Why hunters use it

- **A board you can arrange.** Compare open programs by platform, see the
  share offering bounties and inspect recent changes. Select a platform to
  open its list. On a wide screen, use **Customize** to move, resize or hide
  panels. Your browser remembers the layout.
- **Quick navigation.** The board and queue stay at the top. **Projects &
  scope** groups the program library, invites, targets, scope checks, changes
  and project inbox. Press **⌘ K** or **Ctrl K** for any page or **/** to
  search programs and scope. [Workspace guide](docs/web-ui.md#navigation).
- **Your results and platform data.** **Reports & performance** holds your
  reports, retest desk, analytics and standing. Under **Platform data**,
  disclosed reports and payouts have separate lists. A payout can be public
  while the report remains private.
- **Appearance.** Blue White is the default for a browser without a saved
  palette. Six palettes support light, dark and system modes. The column
  picker and appearance settings share a compact table option.
- **See new scope first.** Quick polls every 15 to 30 minutes catch new programs,
  invites and scope; the hunt board ranks the fresh attack surface of the
  last 7, 14 or 30 days by how promising it is.
- **Private invites alongside public programs.** Pending invitations are
  listed, and on HackerOne, Bugcrowd and Intigriti accepted from HuntDeck.
- **Review scope withdrawals.** [Batch validation](docs/api.md#scope-validation)
  checks an existing inventory against its original program, including
  archived entries and the last successful scope check. New notification
  channels include [removal alerts](docs/notifications.md#scope-withdrawals).
- **The full history.** Scope added, removed and edited, policy and bounty
  table changes with word-level diffs, programs launched, paused and reopened,
  dated from the platforms' own history where they keep one.
- **HuntScore.** Which programs are worth your time now: fresh scope, low
  competition, payouts and response times, compared within each platform,
  with the reasons shown.
- **Evidence you can inspect.** Scoring distinguishes current, stale and missing
  statistics, compares bounty amounts within the same platform and currency,
  and explains target-level reward eligibility. The queue evaluates all eligible
  candidates before retaining a program-diverse shortlist; filters and pagination
  stay consistent across the page, API, CLI and MCP. Each daily queue snapshot
  keeps the scores used to build it, even after later polls update the charts.
  **Ranking overview** shows when the next 90-day observation window ends.
  **Score details** expands below the selected row across the full table.
- **Keep the chosen scope.** Open a recommended target in its exact scope entry,
  review the rules before exporting, and prepare a program/target-scoped scanner
  handoff. Previewing does not start a scan; eligibility is checked again before
  task creation.
- **Payment evidence.** The [program API](docs/api.md#payment-evidence)
  and MCP show advertised amounts separately from reported totals and
  estimates. Each severity lists paid reports and how many amounts were
  visible for its average and maximum.
- **Public program stats.** Bounties paid, reports received and resolved in
  the last 90 days, average bounty, response times, disclosed reports,
  charted over time, and a feed of every bounty HackerOne and Bugcrowd show
  as paid, disclosed or not.
- **Straight into your tools.** Plain-text target lists for recon pipelines,
  Burp, ZAP and Caido scope files, CSV, Atom feeds, a scope check for
  subfinder output (`… | curl --data-binary @- …/api/v1/match?format=txt`),
  and a REST API with an OpenAPI description.
- **Notifications.** Discord, Telegram, Bark (iOS), ServerChan (WeChat) or webhooks: new invites, launches,
  new scope, bounty raises, as they happen or as a daily digest.
- **Your reports.** See the platform decision, severity changes, replies and
  activity. GObugfree rejection categories and explanations are searchable.
  [Retest desk](docs/web-ui.md#report-reviews) separates reopenings and requests
  for information from routine activity after closure. Record local progress
  and outcomes in the app or via [MCP](docs/mcp.md#recording-a-retest).
  Download a redacted history when needed. Analytics includes decision times and
  reversal rates. Replies sync by default. Write-ups and their version
  history require opt-in. Internal notes are excluded.
- **Email for signups.** With [HuntMail](https://github.com/mdpsec/huntmail)
  (a catch-all inbox on your own Cloudflare account), each program gets an
  Email tab: make a fresh address for it in one click, and read its mail with
  the one-time codes and links ready to copy, newsletters kept out of the
  way, and senders you're done with blocked. Open **Project inbox** to
  deploy with a Cloudflare domain and API token or connect an existing
  HuntMail using its URL and API key.
- **Notifications.** Discord, Telegram or webhooks: new invites, launches,
  new scope, bounty raises, and on your own reports a bounty, a new state or
  a question for you, as they happen or as a daily digest.
- **First-class 1Password Vaults, Environments & Passkeys.** Keep platform
  logins, API tokens, integration keys, notification webhooks, and held program
  test credentials in 1Password instead of plaintext SQLite — via immutable
  `op://` Vault references, automatic **1Password Environments** fallback, a
  dedicated `/1password` hub page with request limits and on-demand codes, CLI/API/MCP health checks, and the opt-in
  Chrome 1Password extension for Passkey/WebAuthn sign-ins
  ([guide](docs/1password.md)).
- **Polite to platforms.** Per-platform rate limits, `Retry-After`, bounded
  retries, and a removal is only recorded from a complete listing, so a
  failed poll never makes your programs look gone.

<p>
  <a href="docs/screenshots/reports.png"><img src="docs/screenshots/reports.png" alt="Reports with pending replies, inactive threads and earnings across platforms" width="49%"></a>
  <a href="docs/screenshots/analytics.png"><img src="docs/screenshots/analytics.png" alt="Analytics: acceptance and duplicate rates, reports and earnings per month, earnings over time" width="49%"></a>
  <a href="docs/screenshots/email.png"><img src="docs/screenshots/email.png" alt="Project inbox with a selected message and its verification link" width="49%"></a>
  <a href="docs/screenshots/huntmail.png"><img src="docs/screenshots/huntmail.png" alt="The HuntMail page: mail per day and per domain, storage, and the blocks that turn mail away" width="49%"></a>
</p>

<sub>Reports, Analytics, Email and the HuntMail page, with made-up programs,
reports and mail. They're your own data, so HuntDeck Public doesn't show
them.</sub>

HackerOne reports display their platform state, including retests. In
**System › Notifications**, opt in to **New comment** for comment counts
and timestamps without the comment text. **Skip automated comments**
can filter out HackerOne bot comments.

## Quick start

You need Docker with Compose.

```sh
git clone https://github.com/NightGlowww/huntdeck.git
cd huntdeck
docker compose up -d --build
```

Open <http://127.0.0.1:8080>. This fork builds the version you checked out,
including on Apple Silicon and ARM servers. No `.env` file is required.

1. **It starts with data.** On its first start HuntDeck downloads the public
   starter seed once (about 35 MB): months of history for the public
   programs, so the hunt board and charts aren't empty while it catches up.
   The optional starter seed is managed in application settings ([seeds](docs/seeds.md)).
2. **Connect your accounts** with [1Password › Connect platform logins](docs/1password.md#connect-platform-logins)
   or choose a connection method under Sync & accounts › Account connections. See
   [Platforms](#platforms). HuntDeck signs in,
   imports everything within a few minutes and keeps it fresh from then on.
   Sync & accounts › Account connections updates connection badges as syncs finish. After a
   restart, **Last sync OK** shows the previous result until the platform
   checks the connection again. In **Sync & accounts › Polling schedule**, open a
   platform with **Edit** to see each credential or change its intervals.
   **Needs attention** isolates failed verification and incomplete or failed
   syncs. **Sync now** opens the menu for a single quick or full sync.
   [Account status](docs/api.md#account-and-sync-health) and the
   `huntdeck_accounts` MCP tool show each platform's sign-in checks, report
   coverage and saved researcher metrics without a fresh login.
   [GObugfree sign-in](docs/1password.md#gobugfree-sign-in) also supports
   accounts with a separate local authenticator.
3. **Optional:** add a Discord, Telegram, Bark (iOS) or ServerChan (WeChat)
   channel in System › Notifications.

HuntDeck has no user accounts and publishes on `127.0.0.1` by default. Use a
private network such as Tailscale or WireGuard to reach it from other devices,
preferably over HTTPS. Manage allowed hostnames and the optional access
password in System › Application & security › Access & security. See
[Security](#security).

The [push checks](docs/deploy.md#what-a-push-checks) select tests by changed
files. Maintainers use [the release command](docs/deploy.md#release-this-fork)
to publish a version through GitHub Actions. Ordinary pushes leave production
unchanged.

Updating this fork: `git pull && docker compose up -d --build`. The database
upgrades in place after a backup. Existing feature configuration is imported
once; later changes belong in the application rather than `.env`.

Backups: `docker compose exec huntdeck /huntdeck backup --to /data/backups/manual.tar.gz`
writes one file with a consistent database snapshot, the settings key and the
platform sessions — no need to stop the container ([details](docs/deploy.md)).

## Deploy it with your AI agent

Using Claude Code, Codex, Cursor or another coding agent with a shell? Paste
this in and it will set HuntDeck up and check it works:

````text
Install HuntDeck (https://github.com/NightGlowww/huntdeck), a self-hosted bug bounty
scope tracker, on this machine with Docker Compose, then check it works.

1. Check that `docker` and `docker compose` work. If they don't, stop and tell
   me how to install them for this OS; don't install anything system-wide
   without asking.
2. Clone the repo into a new directory (e.g. ~/huntdeck) and `cd` into it.
   Read AGENTS.md (its "Installing it for a user" section), README.md and
   .env.example.
3. Start without an .env file. Accounts, models, notifications and access
   protection are configured in the application and saved in its data volume.
   Never print, log or repeat credentials, and never commit databases or data/.
4. Keep HuntDeck on localhost: leave HUNTDECK_PUBLISH unset, or set it to
   127.0.0.1:<port> if 8080 is taken. Do not publish it on a public interface.
5. Run `docker compose up -d --build`.
6. Keep retrying `curl -fsS http://127.0.0.1:<port>/healthz` until it
   connects and returns {"status":"ok"} (up to two minutes on the first
   start: it downloads and loads the starter seed before it listens), then check `curl -s http://127.0.0.1:<port>/api/v1/status`
   lists programs per platform (empty if the starter seed couldn't be
   downloaded and I gave no credentials yet: that's fine). If something fails, read
   `docker compose logs --tail 100 huntdeck` and fix it.
7. Open Sync & accounts > Account connections so I can connect a platform. Verify the save,
   application and connection states; show the next useful action if a platform
   needs two-factor verification or refuses a login.
8. Tell me the URL, how many programs it holds, and, if I want to reach it
   from other devices, how to do that over Tailscale or WireGuard
   (the host port plus System > Application & security > Access & security) without exposing it to
   the internet.
````

## Platforms

| Platform | What HuntDeck needs | How it reads it |
|---|---|---|
| HackerOne | API username and token; optional website login for private programs' stats and pending invitations | Official Hacker API |
| Bugcrowd | Email, password and optional authenticator key or [1Password one-time password](docs/1password.md#bugcrowd-sign-in), or public programs without an account | The login browser selects Google Authenticator when available |
| Intigriti | Personal access token ; optional website login for what the API lacks | Official researcher API |
| YesWeHack | Email, password and authenticator secret, or public-program mode | The API the website uses |
| VulBox (漏洞盒子) | Account and password (`VB_ACCOUNT`, `VB_PASSWORD`, optional `VB_TOTP_SECRET`), `VB_SESSION` (`vulbox_token`), or public-program mode | The JSON API the website uses (`vapi.vulbox.com`), signed in via browser/VNC or session token |
| IssueHunt | User API key from Preferences › API, or public-program mode | Official REST API (`api.issuehunt.io`) |
| GObugfree | Email, password and authenticator secret, `GBF_TOKEN`, or public-program mode | The API (`app.gobugfree.com`) and Keycloak OAuth / login browser |
| Inspectiv | Email and password, or `INS_TOKEN` (40-hex DRF token) | The researcher DRF API (`api.bounty.inspectiv.com`), signed in via browser/VNC or token |
| CyberBay | Email or an international phone number (country code separated by a space or hyphen), password, and optional authenticator secret, or `CB_TOKEN` (`accessToken` or `Cookie`) | The API (`api.cyberbay.tech`) and login browser (`community.cyberbay.tech`) |
| Anything else | A script of yours that writes a JSON document | [Custom sources](docs/custom-sources.md) |

Your own reports (Reports, Analytics) come with the HackerOne token, the
Bugcrowd login, the Intigriti website login, the VulBox login/session (CNY),
the IssueHunt API key (JPY), the GObugfree login/token (CHF/EUR/USD), the
Inspectiv login/token (USD) and the CyberBay login/token; YesWeHack's aren't read yet.

Programs that aren't on any platform can be added by hand (**Add program** on
Programs). Where HuntDeck reads a platform's website rather than an official
API, that's unofficial: it can break when the site changes, and whether it
suits the platform's terms is yours to judge. Keep the default rates. Details
for each platform, including request budgets: [docs/platforms.md](docs/platforms.md).

## Documentation

- [Configuration](docs/configuration.md): the environment variables, plain
  `docker run`, data and backups, how polling stays polite
- [1Password](docs/1password.md): Vaults, Environments, the `/1password` hub,
  test credential sync, Passkey extension, CLI/API/MCP and security model
- [The web UI](docs/web-ui.md): each page, HuntScore, saved views, keyboard
  shortcuts
- [A day with HuntDeck](docs/daily-use.md): the order to open the pages in,
  and what to do with what they say
- [API and command line](docs/api.md): endpoints, exports, piping recon
  output through the scope check
- [MCP](docs/mcp.md): serve a running instance to an agent (programs,
  targets, scope checks, changes, disclosed reports)
- [Notifications](docs/notifications.md): Discord, Telegram, Bark (iOS),
  ServerChan (WeChat), webhooks, and their rules
- [The pipeline](docs/pipeline.md): scope in, findings out — every link, the
  code that owns it, and the test that holds it shut
- [Platforms](docs/platforms.md): what's read from each platform, and how
- [Seeds](docs/seeds.md): the starter seed, and sharing your public data
- [Custom sources](docs/custom-sources.md) and
  [adding a platform](docs/adding-a-platform.md)
- [What is known to be rough](docs/audit/health-2026-11.md): the two
  independent reviews of this codebase, what they found, what was fixed and
  what is still open — including the numbers behind both claims
- [November 2026 at a glance](docs/audit/timeline-2026-11.md): the four
  reviews in one page, the five findings worth the exercise, and three claims of
  ours that were wrong

A taste of the API:

```sh
curl -s "http://127.0.0.1:8080/api/v1/targets?kind=wildcards&bounty=1"        # one per line
curl -s "http://127.0.0.1:8080/api/v1/targets?kind=wildcards&since=24h"       # what's new today
curl -s "http://127.0.0.1:8080/api/v1/programs?sort=huntscore&limit=20"       # best to hunt now
subfinder -d example.com -silent | curl -s --data-binary @- \
  "http://127.0.0.1:8080/api/v1/match?format=txt"                              # keep the in-scope hosts
```

## Security

HuntDeck has **no user accounts** by design: one operator, one copy. It is
meant to be reached only by you:

- The compose file publishes the port on `127.0.0.1` only. From other
  devices, use a private network such as Tailscale or WireGuard, and add the
  hostname in System › Application & security › Access & security.
- **Use HTTPS from other devices.** Plain HTTP across a home or office LAN
  can be read by anyone on that network, private programs and test
  credentials included. With Tailscale, `tailscale serve --bg 8080` gives
  you `https://<machine>.<tailnet>.ts.net` while HuntDeck stays on
  `127.0.0.1` (add that name in System › Application & security › Access & security);
  a reverse proxy such as Caddy on your private network does the same. Plain
  HTTP over a tailnet or WireGuard is encrypted by the tunnel and works too.
- **Enable an access password in System › Application & security › Access & security** as an
  additional gate while keeping network access private. The login page
  asks for the password once, keeps a 30-day signed cookie, and limits one
  address to 8 tries per 10 minutes. Changing the password signs every
  browser out. Without a password, anyone who can reach HuntDeck can read
  your private program scope and trigger polls.
- Requests whose `Host` isn't an IP, `localhost` or an allowed hostname are
  refused (DNS rebinding), and cross-site form posts and API calls are
  rejected.
- The container runs as a non-root user, and the compose file gives it a
  read-only root filesystem and no capabilities.

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Privacy

- No telemetry. HuntDeck talks only to the platforms you configure, the
  notification channels you add and your HuntMail Worker if you set one up
  (plus Cloudflare's API, `api.cloudflare.com`, only while HuntDeck sets
  HuntMail up or updates it), and, once, a new install's download of the
  public starter seed from GitHub (optional; the request carries nothing of yours).
  If you have earnings in a currency other than US dollars, it also reads the
  European Central Bank's public exchange rates (`www.ecb.europa.eu`) about
  once a day, to show them in dollars; `HUNTDECK_EXCHANGE_RATES=false` (or
  System › Application & security) turns that off.
- Account and feature credentials, including notification connections, live
  encrypted in the database. The key is `secret.key` in the data directory.
  Secrets are never logged or returned to forms; legacy environment values
  are imported once and do not remain a fallback.
- Private program scope is confidential under each platform's terms. Don't
  share your database; a seed (`huntdeck seed export`) holds only public
  programs that were never private, without your account's data. Your own
  reports are never in a seed.

## Development

Requires Go (the version in `go.mod`).

```sh
make test   # go test -race -timeout 30m ./...
make lint   # go vet + golangci-lint
make vuln   # govulncheck
make check  # all three: what a change must pass
make run    # local server on 127.0.0.1:8080, data in ./data
make docker # build the image
```

Changes go in as pull requests; [CHANGELOG.md](CHANGELOG.md) lists what each
release brought.

## Feedback

Found a bug or want a feature? [Open an issue](https://github.com/mdpsec/huntdeck/issues).
For anything else, or to hear about new releases, follow
[@mdp_sec on X](https://x.com/mdp_sec) and send a message there.


## License

[Functional Source License 1.1](LICENSE) (FSL-1.1-ALv2). Use it, self-host
it and change it for any purpose, including your paid bug bounty work and
professional services; what it doesn't allow is selling HuntDeck, or
offering it as a product or hosted service, in competition with it. Each
release becomes Apache-2.0 two years after it's published.
