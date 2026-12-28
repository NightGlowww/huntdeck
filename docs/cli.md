# huntdeck on the command line

The container runs `huntdeck serve`; everything else is a one-off you run with
`docker compose exec huntdeck /huntdeck <command>` (or `/huntdeck <command>` inside
the container). Every command reads the data directory from `HUNTDECK_DATA_DIR`,
and the ones that can take `--data` say so.

## Looking at what is stored

- **`huntdeck status`** — programs and scope per platform, and the last polls.
- **`huntdeck session --url URL --to FILE [--data DIR]`** — create a private
  access-session file for local checks and integrations from the application's
  saved access configuration. It does not print a password or cookie, does not
  initialize or migrate the database, and refuses to overwrite an existing file.
  The Netscape cookie file is created with mode `0600`; delete it after use.
  Missing or unreadable settings fail without falling back to environment values.
- **`huntdeck changes [--since 24h] [--limit 200]`** — recent changes, newest first.
- **`huntdeck reports [--platform h1]`** — read your own reports from the
  configured platforms (HackerOne, Bugcrowd, Intigriti, YesWeHack, VulBox,
  IssueHunt, GObugfree, Inspectiv and CyberBay) now
  using your report content preferences. The command prints counts only.
- **`huntdeck reports evidence --id N [--format json|markdown|mcp] [--data DIR]`**
  reads one stored report from SQLite in read-only mode and prints the
  [redacted evidence](api.md#report-reviews) to stdout. It opens no platform
  client, needs no browser or platform grant and never initiates a sync.
  With `--format mcp` the process closes SQLite, then serves only that
  redacted snapshot over stdio until the input closes.
- **`huntdeck score [-n 25]`** — recompute HuntsScores now and print the best.
- **`huntdeck queue [--limit 40] [--explain] [--candidates 2000] [--platform P] [--program PLATFORM/HANDLE] [--kind K] [--paying] [--bounty] [--ready] [--artex] [--added Nd] [--one] [--scanned yes|no] [--fresh]`** —
  evidence-based target priority. Saved rows and `--fresh` use the same filters;
  an empty result never falls back to the entire queue. `--explain` reads saved
  factor evidence unless `--fresh` explicitly requests recomputation. `--candidates`
  limits retention after all eligible candidates have been scored, not a differently
  ranked preselection. `--one` chooses each program's best matching target.
  `--paying` retains its program-level meaning; `--bounty` requires target-level reward eligibility; `--ready` keeps only Go-ready targets without account, phone/OTP, coupon or automation blockers; `--artex` keeps only ARTEX execution-ready targets (2-account HTTP/API production scope excluding downloads/binaries/staging/testnet, verified 90d payouts, no OTP/CAPTCHA/0-valid friction). Invalid/empty/repeated program
  selectors, invalid windows and extra positional arguments are rejected.
- **`huntdeck audit-texts [-limit 10] [-json]`** - ask the decision model whether
  the sentences it writes about a target are supported by the numbers behind
  them. The claims come from the renderer and the evidence from the stored
  inputs: two paths meant to agree. Exits 1 when a sentence reads as
  unsupported, so a scheduled run can catch a formatting drift. Uses the decision model configured in the application.
- **`huntdeck intigriti [-json]`** - your own state on Intigriti: reputation,
  rank, whether the identity check is done, pending invitations and
  applications, and the payouts the researcher API exposes (marked BETA
  there). Reputation and rank exist only in the web app, so this needs a web
  login as well as a token.
- **`huntdeck triage [-file finding.json] [-json]`** - ask the decision model whether a
  finding would survive triage, before spending a submission. It answers two
  questions: would a triager accept this, and do the supplied artefacts prove
  the impact. The two numbers separate the cases a single verdict collapses:
  out of scope scores low on both axes, a real but unproven bug scores high on
  the first and low on the second. It also rates the finding's severity on a
  five-level scale (0 informational to 4 critical), which is a Score rather
  than a choice: the answer can sit between two levels. Uses the decision model configured in the application.
- **`huntdeck backtest [-top 10] [-horizon 2160h]`** — descriptive comparisons
  on shared, versioned daily snapshots after the full outcome window completes
  (90 days by default). `-top` accepts 1–100; `-horizon` must be a positive whole
  number of UTC days, respecting day-level acceptance dates. A day's latest
  snapshot is evaluated from the following UTC day, so same-day outcomes do not
  leak into their own ranking. Legacy, unpaired, incompatible and immature days
  are reported separately, never silently combined.

  The command opens the database read-only. For a backup older than schema
  102, upgrade a working copy first. From schema 102 onward, each queue build
  saves its source scores, eligibility and currencies together with the queue
  for that UTC day. Later polls can update the charts independently. Older
  dates qualify only when the original score records still match the queue.

  Accepted and resolved/bounty-activity feeds are deduplicated by program and
  report before choosing the window. Latest displayed totals are observed-value
  proxies, not a dated payout ledger; bound-only events and unsupported currencies
  are counted rather than treated as known zero. Precision retains an unknown
  interval, and capture/NDCG are unknown when no convertible amounts exist.
  Per-platform coverage explains what was observed. Sync markers cannot prove
  continuous complete negative labels, so neither eight snapshots nor a favourable
  descriptive comparison establishes that the current ranking improves returns.

## Getting data out

- **`huntdeck export KIND`** — targets as plain text: `wildcards`, `domains`,
  `urls`, `ips` or `cidrs`. `--platform h1`, `--bounty`, `--private`,
  `--include-paused`, `--include-ignored`, `--tag NAME`, `--oos` for the
  out-of-scope list. This is what feeds recon tools.
- **`huntdeck match HOST`** — which programs cover a host, IP or URL. With `-` it
  reads a list from stdin and prints the in-scope ones (`-all` keeps every line
  with its verdict).

## Polling

- **`huntdeck poll [--platform h1] [--mode full|quick] [--limit N] [--force-removals] [--refetch-scope] [--handle HANDLE]`**
  — poll now instead of waiting for the scheduler. `--limit` never removes
  anything; `--force-removals` is for a listing that really did shrink.
- **`huntdeck stats [HANDLE…] [--platform h1]`** — fetch a program's public stats
  without a full poll.

## Backups

- **`huntdeck backup [--to FILE] [--keep N] [--no-sessions] [--verify=false]`** — one file holding
  the database, the settings key and the sessions; it reads the archive back
  before reporting success.
- **`huntdeck restore --from FILE [--data DIR] [--dry-run] [--force] [--no-sessions]`**
  — unpack such a file. Stop HuntDeck first, or point `--data` at a scratch
  directory. `scripts/restore-drill.sh` does exactly that and checks the copy.
- **`huntdeck compact [--dry-run]`** — VACUUM, to return the space deleted rows
  leave inside the file. Stop HuntDeck first.

## Health and setup

- **`huntdeck doctor [--short]`** — the data directory, schema, integrity, key, space,
  backup freshness, whether the proxy answers, and how fresh the polls, the queue
  and the score history are. `FAIL` lines mean something is wrong. `--short`
  prints only the failures and warnings, for a cron job that should stay quiet
  until there is something to say; the exit status is the same either way.
- **`huntdeck scan-handoff [--program platform/handle] [--targets a.example.com,b.example.com]`** — hand over the selected program and/or named targets through the same guarded path as the page. The filters combine before the candidate limit, so a host shared by two programs stays within the selected program. With neither flag, the command sends the next global FIFO batch; this is still a one-off manual run even when scheduled handoff is off. Explicitly empty or invalid selectors, including empty comma-separated target members, exit 2 before opening the data directory. A valid selection with no currently eligible targets exits 1 and never falls back to the global backlog. Capacity, node, second-opinion and record-before-start checks still apply; choosing a program alone does not approve a confirm-first opinion.
- **`huntdeck scan-reconcile [-limit 50] [-tasks]`** — read what the scanner says about the
  tasks HuntDeck created (its `get_task`: status, progress, end time) and keep
  the outcome, so a finished or failed handoff is no longer known to the scanner
  alone. A task deleted on the scanner side is recorded as gone; a network or
  auth failure stops the pass rather than marking everything gone.
  `-tasks` prints the tasks the pass walks, in its order, with the state and when
  each was last read: the table to look at when rows stay `(unread)`.
- **`huntdeck scan-clear [--task ID,...]`** - forget the scan handoffs HuntDeck
  recorded, so those targets are candidates again. The scanner's own tasks are
  deleted on its page: the key HuntDeck holds has five tools and none deletes.
- **`huntdeck account [--platform h1]`** - your standing on each configured
  platform: HackerOne reputation, signal and impact; Bugcrowd weekly submission
  allowance and acceptance rate; Intigriti reputation and rank. Each lives
  somewhere different, so the command asks each platform for what it has.
- **`huntdeck bugcrowd-caps [--engagement HANDLE]`** - what Bugcrowd allows this
  account to submit: the weekly cap and what is left of it, the acceptance rate
  against the 50% threshold that lifts the cap, and the next reassessment. It
  reads one engagement's submission page, because that page is where Bugcrowd
  renders the numbers; there is no API for them.
- **`huntdeck seed export FILE [--signed-out]`** / **`huntdeck seed import FILE`**
  — write the public programs for someone else to start from, or load such a file
  into an empty install.

## The optional model

- **`huntdeck ai-check [--data DIR]`** — asks the configured endpoint one question and reports
  whether the key, the model and the endpoint agree.
- **`huntdeck ai-extract [--platform h1] [--limit 25] [--force] [--clear]`** —
  asks the model for the rules each program's policy states, cached against the
  policy's hash and shown beside the quoted rules. `--clear` drops every cached
  reading. Without a model configured in the application it says so and does nothing.

## 1Password

- **`huntdeck onepassword status|verify|vaults|environments|sync-creds [--json]`** —
  inspect and operate the 1Password integration without printing secret values.
  `status` reports the provider, vault/environment metadata, Chrome extension
  state, and binding counts; `verify` resolves every stored `op://` reference
  in `app_settings` and `notify_channels` and reports pass/fail per binding;
  `vaults` lists accessible vaults (IDs and titles); `environments [--name ENV]`
  lists accessible 1Password Environments (Service Account mode), or variable
  metadata without revealing values when `--name` is given; `sync-creds [--vault ID] [--program P/H]`
  upserts held program test credentials into `--vault`, falling back to
  `HUNTDECK_1PASSWORD_CREDS_VAULT`, `HUNTDECK_1PASSWORD_VAULT`, or the first
  accessible vault. All subcommands accept `--data DIR` and `--json`. See
  [docs/1password.md](1password.md).

## Running inside the container

- **`huntdeck healthcheck`** — asked by the image's Healthcheck: it calls
  `/healthz` on this instance and exits non-zero when it does not answer.
  Nothing for a person to run.
- **`huntdeck migrate`** — applies the database migrations and exits. `serve`
  does the same on start, having taken a backup first; this is for running
  them on their own, with the server stopped.

## Serving

- **`huntdeck serve`** — the web UI, the API and the scheduled polls. The
  container's default command.
