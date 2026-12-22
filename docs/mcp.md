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
| `huntdeck_status` | Programs and scope entries per platform, last poll |
| `huntdeck_invites` | Private programs you were invited to (`platform`, `sort`, `limit`, `offset`) |
| `huntdeck_programs` | Search programs (`q`, `platform`, `state`, `bounty`, `sort`, `limit`, `offset`) |
| `huntdeck_program` | One program in full, by `platform` and `handle`, `parts` picks the projection (default `facts,brief,rules`; `scope_limit`/`scope_offset` page the scope: a full program with 5,000 disclosures is a megabyte); includes deterministic `testability` Go/No-Go pre-flight fields (`artex_ready`, `authorized_roots` for wildcard suffixes only, `authorized_hosts_and_paths` for exact host/path scope constraints, `staging_only_scope`, `verified_payout_90d`, `zero_valid_history`, `captcha_or_bot_block`) |
| `huntdeck_programs_csv` | The matching programs as CSV text, every column |
| `huntdeck_targets` | In-scope targets (`kind`, `platform`, `q`, `scope`, `bounty`, `added`, `tag`, `sort`, `limit`, `offset`) |
| `huntdeck_match` | Which programs list a host, IP or URL in scope |
| `huntdeck_match_many` | The same for a list of hosts (one per line, up to 5,000): recon output straight in, the in-scope subset out |
| `huntdeck_changes` | What changed (`since`, `platform`, `kind`, `program`, `limit`) |
| `huntdeck_changes_text` | The same changes as text: date, program, what happened, asset |
| `huntdeck_disclosed` | Disclosed reports (`q`, `platform`, `severity`, `cve`, `sort`, `limit`) |
| `huntdeck_paid` | Paid reports feed across platforms (`q`, `platform`, `visibility`, `min`, `disclosed`, `since`, `sort`, `limit`, `offset`) |
| `huntdeck_reports` | Your own submitted reports, titles and bounties only (`q`, `platform`, `status`, `state`, `severity`, `year`, `since`, `sort`, `limit`, `offset`) |
| `huntdeck_report` | One of your own reports in full detail (`id`): timeline events and synced replies (author, role, body), excluding write-ups, PoCs and internal notes |
| `huntdeck_reports_analytics` | Analytics across your own reports: acceptance/duplicate rates, monthly earnings and triage times (`range`, `from`, `to`) |
| `huntdeck_scope_text` | A program's scope entries as plain text, one per line |
| `huntdeck_export` | The scope as a Burp, ZAP or Caido import file (the body to save) |
| `huntdeck_queue` | Relative target priority (v8 testability-first and strict ARTEX execution readiness) with filtered pagination (`program=platform/handle`, `platform`, `kind`, `added`, `paying`, `bounty`, `ready`, `artex`, `one`, `scanned`, `limit`, `offset`) and optional `explain`; each row includes `artex_ready` (hard-gated on verified 90d payouts, production non-staging HTTP/API surface excluding downloads/binaries, and no CAPTCHA/OTP), plus evidence/coverage status, not an earnings forecast |
| `huntdeck_board` | The Hunt board in one answer: totals, this week's churn, reopened and paused programs, top hunts |
| `huntdeck_stats` | Program public stats and currency totals (`q`, `platform`, `bounty`, `sort`, `limit`, `offset`) |
| `huntdeck_platform_stats` | Platform-level totals and 12-month time series (`platform`, `visibility`, `q`, `bounty`, `sort`, `rev`, `limit`, `offset`) |
| `huntdeck_poll` | Ask the instance to poll a platform now (`platform`, optional `mode`: `quick`, `full`, `web`; at most once a minute per session) |

Each returns the API's JSON as text; a failure (wrong password, unknown
program) comes back as a tool error the agent can read, not as a crash.

### A session, in the order an agent makes it

Walked through against a live instance, to check the tools are enough on their
own:

| Step | Call | What comes back |
|---|---|---|
| what is worth today | `huntdeck_queue {limit: 5, explain: true}` | five rows with score and reasons; `factors` names what held each one back (`quality x0.78, personal x0.90` on the first) |
| is it safe to start | `huntdeck_program {platform, handle, parts: "facts,brief,rules"}` | `rules` as structured items — a `header` with the exact string to send, an `email` alias, a `warn` for what the policy forbids; when a model has read the policy the answer also carries `ai_rules` (a paraphrase, with `ai_model`); `facts` for triage, safe harbour, industry; `brief` for the policy text |
| what do I attack | the same answer's `scope` (summary) or `parts: "scope"` with `scope_limit` | in-scope assets, with the program's own notes |

That is enough to go from "which target" to "ready to test" without opening a
browser. The payloads are 0.7 KB for the queue and about 64 KB for one program's
facts, brief and rules (the full program is 155 KB).

## What it does not do

A session may make 120 calls a minute; a loop is told to wait rather than
left to hammer the instance's database.

It does not change settings, credentials, channels or scope — the only
write is `huntdeck_poll`, which asks for a poll the scheduler could have run
anyway, and even that is capped at one a minute: a tool an agent can loop is
a load test on platforms we share with everyone else. Everything else is the
same read the web UI does.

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

