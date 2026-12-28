# HuntDeck over MCP

Open **Integrations › MCP server** to create a connection key and copy the client
configuration. HTTP clients connect to `/mcp/rpc`; the optional `huntdeck-mcp`
process provides stdio transport. Both expose the same documented tools over
HuntDeck's APIs and use the existing single access gate, not user accounts.

Model-dependent tools use the server's saved and applied configuration. Configure
the decision model once in HuntDeck; changing it does not require copying model
keys into each client. A settings restart replaces the server-side MCP instance
while requests within one lifetime share the call budget.

## Running the stdio client

For a local operational check, generate a private session from the application's
stored access configuration rather than copying its password:

```sh
make build
./bin/huntdeck session --data /path/to/data --url http://127.0.0.1:8080 \
  --to /private/new-session.cookies
./bin/huntdeck-mcp --url http://127.0.0.1:8080 \
  --cookie-file /private/new-session.cookies
```

The file is created exclusively with mode `0600`; remove it after use. It contains
an access credential and must not be shared, committed or printed. A bad or
expired file is refused, never replaced by an old password or token. An explicit
unprotected-installation file is supported too.

`--url`, `--cookie-file` and `--read-only` configure only this client's transport;
`--help` lists them. Flags take precedence over compatible client environment
inputs (`HUNTDECK_URL`, `HUNTDECK_COOKIE_FILE`, `HUNTDECK_MCP_READONLY`). Token/password
client inputs remain compatible when no cookie file is selected. These are not
application feature settings. The app's decision-model keys are never sent to
the client. Unknown or incomplete flags fail instead of silently selecting a
different instance.

`--read-only` offers only the look-ups and refuses write tools even if a client
asks for them by name. It is a client behavior, not a separate role or token scope.

### One redacted report over stdio

Run `huntdeck reports evidence --id N --format mcp` on the host that owns
the data. This offline process reads exactly one report, closes SQLite and
serves only `huntdeck_report` with empty arguments. Other tools, selector
changes and full-detail requests are rejected. It holds no platform grant
or HuntDeck API credential. Restart the reader to load a new snapshot.

### Failures

A tool failure is `isError: true` with a concise explanation. A session refusal
means the access configuration has changed or the session has expired; issue a
new local session or update the connection key in the client. A connection refusal
means the selected instance cannot be reached. Large answers are refused rather
than truncated (8 MiB).

For desktop clients, prefer the HTTP configuration copied from the MCP page.
A stdio-capable client can instead launch `huntdeck-mcp` with the arguments above.

## Tools

| Tool | What it answers |
|---|---|
| `huntdeck_status` | Program counts, per-mode poll results, warnings, request and failure counters |
| `huntdeck_accounts` | Local account health, per-method verification, per-mode sync outcomes, report counts and standing. Optional `platform` |
| `huntdeck_invites` | Private programs you were invited to (`platform`, `sort`, `limit`, `offset`) |
| `huntdeck_programs` | Search programs with `payout_confidence`, `paid_source` and `last_paid_at` (`q`, `platform`, `state`, `bounty`, `sort`, `limit`, `offset`) |
| `huntdeck_program` | One program including [payment evidence](api.md#payment-evidence) by severity, by `platform` and `handle`, `parts` picks the projection (default `facts,brief,rules`; `scope_limit`/`scope_offset` page the scope: a full program with 5,000 disclosures is a megabyte); includes deterministic `testability` Go/No-Go preflight fields (`artex_ready`, `authorized_hosts_and_paths` for exact host/path ARTEX scope verification after filtering candidates with `huntdeck_queue` `{artex: true}`, `authorized_roots` for wildcard suffixes only — never use `authorized_roots` equality to reject single-domain targets, plus `staging_only_scope`, `verified_payout_90d`, `zero_valid_history`, `captcha_or_bot_block`) |
| `huntdeck_programs_csv` | The matching programs as CSV text, every column |
| `huntdeck_targets` | In-scope targets (`kind`, `platform`, `q`, `scope`, `bounty`, `added`, `tag`, `sort`, `limit`, `offset`) |
| `huntdeck_match` | Which programs list a host, IP or URL in scope |
| `huntdeck_scope_validate` | Review an existing inventory in one program. Requires `program` (platform/handle) and `hosts` (array of up to 5,000 strings). Optional `max_age_seconds` rejects stale data. See [scope validation](api.md#scope-validation). |
| `huntdeck_match_many` | The same for a list of hosts (one per line, up to 5,000): recon output straight in, the in-scope subset out |
| `huntdeck_changes` | What changed (`since`, `platform`, `kind`, `program`, `limit`) |
| `huntdeck_changes_text` | The same changes as text: date, program, what happened, asset |
| `huntdeck_disclosed` | Disclosed reports (`q`, `platform`, `severity`, `cve`, `sort`, `limit`) |
| `huntdeck_paid` | Paid reports feed across platforms (`q`, `platform`, `visibility`, `min`, `disclosed`, `since`, `sort`, `limit`, `offset`) |
| `huntdeck_reports` | Personal reports with `platform`, numeric `program`, `q`, `status` (including `reopened`, `reopened_then_rejected`, `needs_retest`, `retested`), `state`, `severity`, `year`, `since`, `updated_since`, `last_activity_since`, `reopened`, `rejection_reason`, `needs_retest`, `sort`, `limit` and `offset`. See [report filters](api.md#report-reviews). |
| `huntdeck_report` | One local `id`. The default `view` of `full` includes official feedback, decision sources, timeline, synced replies, opted-in write-up and review history. Set `view` to `evidence` for redacted JSON. Both views read the local snapshot without using platform credentials. |
| `huntdeck_reports_analytics` | Personal report analytics including decisions, duplicate rates, rejection categories, review times and outcomes, for one `platform` or all platforms, with `range`, `from` and `to` |
| `huntdeck_scope_text` | A program's scope entries as plain text, one per line |
| `huntdeck_export` | The scope as a Burp, ZAP or Caido import file (the body to save) |
| `huntdeck_queue` | Relative target priority (v8 testability-first and strict ARTEX execution readiness) with filtered pagination (`program=platform/handle`, `platform`, `kind`, `added`, `paying`, `bounty`, `ready`, `artex`, `one`, `scanned`, `limit`, `offset`) and optional `explain`; each row includes `artex_ready` (hard-gated on verified 90d payouts, production non-staging HTTP/API surface excluding static/installer downloads and binaries, no CAPTCHA/OTP gates even with held credentials, healthy competition density, and no 0-valid personal history). Treat `artex: true` as the execution-ready candidate pool, then verify concrete host/path scope against `huntdeck_program` `testability.authorized_hosts_and_paths`; evidence/coverage status, not an earnings forecast |
| `huntdeck_board` | The Hunt board in one answer: totals, this week's churn, reopened and paused programs, top hunts |
| `huntdeck_stats` | Program public stats and currency totals (`q`, `platform`, `bounty`, `sort`, `limit`, `offset`) |
| `huntdeck_platform_stats` | Platform-level totals and 12-month time series (`platform`, `visibility`, `q`, `bounty`, `sort`, `rev`, `limit`, `offset`) |
| `huntdeck_onepassword_status` | 1Password integration status: provider, vault and Environment metadata, auto-sync and Chrome extension flags, and binding health summary (never secret values) |
| `huntdeck_onepassword_verify` | Live verification using 1Password quota. Optional `platform` limits checks to one platform. Omission checks all references |
| `huntdeck_poll` | Request a sync with `platform` and optional `mode` (`quick`, `full`, `web` or `reports`). Once per minute per platform |

Each returns the API's JSON as text; a failure (wrong password, unknown
program) comes back as a tool error the agent can read, not as a crash.

### A session, in the order an agent makes it

Follow this two-step v8 ARTEX preflight sequence to go from candidate selection
to verified, execution-ready scope without opening a browser:

| Step | Call | What comes back |
|---|---|---|
| 1. candidate filter first | `huntdeck_queue {artex: true, one: true, limit: 5, explain: true}` (optionally `scanned: "no"`) | up to five execution-ready candidates with score, reasons and `factors` (`quality x0.78, personal x0.90` on the first). `artex: true` filters out static/installer URLs, staging/testnet hosts, unverified-90d-payout programs, CAPTCHA/OTP gates, fortresses, and 0-valid personal history — still inspect already-scanned reasons, hunter/asset competition density, and real two-account business workflows before picking a target |
| 2. exact scope preflight | `huntdeck_program {platform, handle, parts: "facts,brief,rules"}` | `rules` as structured items (exact `header` string, `email` alias, `warn` items; plus `ai_rules`/`ai_model` when extracted), `facts` (triage, safe harbour, industry), `brief`, and `testability`: validate the chosen `artex=true` target's host and path against `testability.authorized_hosts_and_paths` — exact single domains (`api.sub.acme.example`), path-scoped URLs (`app.acme.example/v2`), and wildcards (`*.suite.acme.example`). Use `testability.authorized_roots` ONLY to check wildcard-suffix coverage (`suite.acme.example`) — never require a single-domain target's apex to appear in `authorized_roots` |
| full scope details (if needed) | the same answer's `scope` (summary) or `parts: "scope"` with `scope_limit` | in-scope assets, with the program's own notes |

Always filter targets with `artex: true` **before** checking
`authorized_hosts_and_paths`, because `authorized_hosts_and_paths` lists all
authorized web/API scope entries including static download paths (such as
`downloads.acme.example/ext/latest.xpi`) that ARTEX must not select directly.

That is enough to go from "which target" to "ready to test" without opening a
browser. The payloads are 0.7 KB for the queue and about 64 KB for one program's
facts, brief and rules (the full program is 155 KB).

## What it does not do

A session may make 120 calls a minute; a loop is told to wait rather than
left to hammer the instance's database.

It does not change settings, credentials, channels or scope — the only
write is `huntdeck_poll`, which asks for a poll the scheduler could have run
anyway, at most once a minute per platform. Use local status tools for
monitoring. Live binding verification contacts 1Password and consumes quota.

### From inside the container

The image contains both executables. Generate a temporary session from its data
volume, pass only the file path, and clean it when the stdio client exits:

```sh
docker exec -i huntdeck sh -c '
  hd_session_dir=$(mktemp -d) || exit 1
  trap "rm -rf \"$hd_session_dir\"" EXIT
  /huntdeck session --url http://127.0.0.1:8080 --to "$hd_session_dir/session.cookies" || exit 1
  /huntdeck-mcp --url http://127.0.0.1:8080 --cookie-file "$hd_session_dir/session.cookies"
'
```

Add `--read-only` to the client command when only look-ups are wanted. This flow
does not assume that a password exists in the container environment.

### huntdeck_policy_check

Ask the decision model whether a testing plan complies with a program's own
policy text. The policy comes from the instance (the same text its Policy tab
shows); the plan comes from the caller. Answers `forbidden`, `check_first` or
`allowed` with P(comply). Configure the decision model in HuntDeck.

Arguments: `platform`, `handle`, `plan` (all required).

### huntdeck_triage

Ask the decision model whether a finding would survive triage, before it is
submitted. Two probabilities come back: would a triager accept it, and do the
supplied artefacts prove the impact. Configure the decision model in HuntDeck.

Arguments: `title`, `in_scope`, `impact`, `evidence` (required), `target`,
`steps` (optional). It changes nothing on the instance.

### huntdeck_accounts

Pass `{"platform":"bugcrowd"}` to inspect one platform, or omit the argument
for all built-in platforms. The answer includes the optional
website sync schedule, latest saved standing,
outstanding standing failures and separate report attempt, read and completion
times. It loads no vault values and never starts a poll. See
[account and sync health](api.md#account-and-sync-health).

### huntdeck_onepassword_status

Read configuration flags, the local readiness state, binding counts and
redacted startup errors. Vault names, Environment names and secrets stay
private. Takes no arguments.

### huntdeck_onepassword_verify

Use `{"platform":"bugcrowd"}` to verify only that platform's saved bindings.
With no arguments this verifies all stored references, including notification
channels. Both forms consume provider quota. See [1Password](1password.md).
