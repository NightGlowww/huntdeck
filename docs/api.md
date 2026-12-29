# API and command line

The API page in the sidebar documents every endpoint and can send GETs for
you; `/api/v1/openapi.json` is the same as an OpenAPI 3.1 description.

With access protection enabled in Settings, a browser sends the session
cookie it gets at the login page, and a script sends either that cookie or an
API token (`Authorization: Bearer …`, minted on the API page).


Targets come back as plain text by default, streamed in full, so they pipe
straight into tools; everything else is JSON. Lists are paged: programs with
`limit` (default 100, max 1000) and `offset`, JSON targets with `limit`
(default 1000, max 5000) and `offset`, changes with `limit`; each returns `total`.
Plain-text targets take `limit` and `offset` too.


```sh
curl -s "http://127.0.0.1:8080/api/v1/targets?kind=wildcards&bounty=1"     # one per line
curl -s "http://127.0.0.1:8080/api/v1/targets?kind=domains&format=json&limit=1000&offset=0"
curl -s "http://127.0.0.1:8080/api/v1/programs?visibility=private"
curl -s "http://127.0.0.1:8080/api/v1/programs?sort=huntscore&limit=20"   # best to hunt, with hunt_score parts and reasons
curl -s "http://127.0.0.1:8080/api/v1/invites?invite=pending"          # invitations you haven't accepted yet
curl -s -X POST http://127.0.0.1:8080/api/v1/invites/intigriti/<handle>/accept  # accept one, then refresh that program
curl -s -X POST http://127.0.0.1:8080/api/v1/programs/gobugfree/<handle>/accept-terms  # accept rules of engagement, then refresh that program
curl -s "http://127.0.0.1:8080/api/v1/programs/hackerone/security"     # everything its page shows
curl -s "http://127.0.0.1:8080/api/v1/board"     # the hunt board's summary
curl -s "http://127.0.0.1:8080/api/v1/changes?since=30d&program=hackerone/security"
curl -sO "http://127.0.0.1:8080/api/v1/programs/hackerone/security/scope.burp.json"   # Burp
curl -sO "http://127.0.0.1:8080/api/v1/programs/hackerone/security/scope.zap.context" # ZAP
curl -sO "http://127.0.0.1:8080/api/v1/programs/hackerone/security/scope.caido.json"  # Caido
curl -s "http://127.0.0.1:8080/api/v1/stats?sort=perreport&bounty=1"     # program stats
curl -s "http://127.0.0.1:8080/api/v1/disclosed?severity=critical&limit=20"  # what others got paid for
curl -s "http://127.0.0.1:8080/api/v1/paid?min=1000&limit=20"               # every bounty paid, disclosed or not
curl -s "http://127.0.0.1:8080/healthz"                                     # {"status":"ok"}; the container healthcheck uses this
curl -s "http://127.0.0.1:8080/api/v1/stats/platforms"     # the Stats page: every platform, with a year of months
curl -s "http://127.0.0.1:8080/api/v1/stats/platforms/hackerone?limit=20"     # a platform and its programs
curl -s "http://127.0.0.1:8080/api/v1/changes?since=24h"
curl -s "http://127.0.0.1:8080/api/v1/changes?since=30d&limit=100&order=oldest"   # newest first is the default
curl -s "http://127.0.0.1:8080/api/v1/match?host=app.example.com"
curl -s "http://127.0.0.1:8080/api/v1/targets?kind=wildcards&sort=best"   # newest, most promising first
subfinder -d example.com -silent | curl -s --data-binary @- "http://127.0.0.1:8080/api/v1/match?format=txt"   # keep the in-scope hosts
curl -s "http://127.0.0.1:8080/api/v1/reports?status=you"     # your reports waiting on your reply
curl -s "http://127.0.0.1:8080/api/v1/reports/1"              # one report with its timeline events and replies
curl -s "http://127.0.0.1:8080/api/v1/reports/analytics?range=year"   # your numbers this year
curl -s "http://127.0.0.1:8080/api/v1/status"
curl -s "http://127.0.0.1:8080/api/v1/1password/status"                    # 1Password metadata & binding summary
curl -s -X POST "http://127.0.0.1:8080/api/v1/1password/verify?platform=bugcrowd"
curl -s -X POST "http://127.0.0.1:8080/api/v1/poll/hackerone?mode=quick"
curl -s -X POST "http://127.0.0.1:8080/api/v1/poll/bugcrowd?mode=reports"   # only your reports, now (Update all)
```

**Test credentials.** Some programs hand out test accounts on their own
systems: for some scope entries on HackerOne, for the whole program on
Bugcrowd (one entry, `scope_id` `program`).
`/api/v1/programs/{platform}/{handle}/credentials` lists those entries and
the set you hold for each: `username`, `password`, and every value as the
platform names it in `fields`, with the program's notes. HackerOne needs its
website login (`H1_EMAIL`, `H1_PASSWORD`), Bugcrowd its login; elsewhere
`supported` is false. A read is kept for 6 hours, then the platform is asked
again (or now, with `refresh=1`).

Unless `ask=0`, it then asks for credentials the way you would, once each,
and reads again to see what came back:

- a pool with sets left, and you hold none (or Bugcrowd can top yours up):
  it claims one ("Get credentials");
- a program that asks a question first (a HackerOne inquiry): when it asks
  only who you are (email, username, alias), it answers once with two of
  your `@wearehackerone.com` aliases, asking for an account on each; when it
  asks for more (a phone, documents, a company, payment, an account you
  make yourself), it sends nothing and marks it `needs_manual`;
- none left on Bugcrowd: it requests a set ("Request credentials").

`actions` says what the call did; each entry's `status` is where it stands
(`held`, `held_no_values` when the program sends them by email, `revoked`,
`available`, `pending` when asked and waiting, `needs_manual`, `inquiry`,
`requestable`, `none_left`, `not_offered`, `gave_up` when a week of claims
got none) and `last_action` what HuntDeck
last did about it. A claim that gets no set (the pool empty, or the
platform refuses) is tried again at most once a day, and after a week of
that HuntDeck stops asking on its own (`gave_up`), until the platform shows
more sets or a top-up, or **Check now** on the program's Credentials tab
tries again. A request isn't repeated for 30 days, and an inquiry is
answered only once. A daily pass does the same for HackerOne's bounty
programs and the Bugcrowd programs you're in: a program at most once a day,
and once nothing has happened to its test credentials for a week, weekly.

`accounts` reads each set you hold as logins, one item per login: HuntDeck
groups HackerOne's named fields (`username1` with `password1`,
`client_username` with `client_password`) and reads Bugcrowd's free text
(`Org: … Username: … Password: …`, several logins in one value split
apart) into `username`, `email`, `password`, `url` and anything else it
identified in `extra` (tenant, role, mfa, phone, message). What it can't
read as a login is still listed, with `parsed` false and a `parse_note`
saying why (a Traffic Control token, a message, a value without labels),
and every item keeps the original text in `raw`: `fields` stay the source
of truth.

`changed_at` says the program rotated a set, `gone_at` that it revoked or
took one back, and `error` that the last read failed (the credentials are
then from the read before). `POST …/credentials/claim` takes a set for the
entry named by `scope` (or the first you don't hold), and refuses (`409`,
code `already_held`) when you hold one for another of its entries, unless
`another=1`. The values are stored encrypted with the data directory's key,
appear nowhere else but the program page's Credentials tab (not other
endpoints, lists, CSV or seeds), are never cached, and a read-only copy
doesn't serve them.

```sh
curl -s "http://127.0.0.1:8080/api/v1/programs/hackerone/<handle>/credentials"
curl -s "http://127.0.0.1:8080/api/v1/programs/bugcrowd/<handle>/credentials?ask=0"   # read only
curl -s -X POST "http://127.0.0.1:8080/api/v1/programs/hackerone/<handle>/credentials/claim?scope=https://app.example.com"
```

**Your reports.** `/api/v1/reports` lists the reports on the Reports page,
latest activity first by default (`sort=submitted|activity|bounty|severity|program|state`),
with its filters (`status=open|you|stale|unpaid|valid|duplicate|closed|paid`,
`platform`, `state`, `severity` and `year`, several comma-separated, `since`,
`q` to search titles and programs; every report unless `status` says
otherwise), paged with `limit` (default 100, max 1000) and `offset`, each with its program,
state (normalised, and the platform's own as `platform_state`), severities,
dates, who it waits on, its payments and earnings per currency. Each payment
keeps the amount and currency paid, with `amount_usd` (at its award day's
exchange rate; null without one, or with `HUNTDECK_EXCHANGE_RATES=false`)
and `by_hand` (a payment the user added to a synced report, such as a
make-it-right payment the platform doesn't show). A duplicate carries what
its platform shows about the report it duplicates: `duplicate_of` (its ID,
from HackerOne and Intigriti) and `duplicate_of_url`, `original_severity`
(`na` where the platform shows it unrated) with `original_severity_source`
(`platform` where HackerOne shows it, `bug_type` where it's the default
priority of the VRT entry Bugcrowd names for it, `triage` where that
entry's priority varies and it's the priority triage set on yours as it
marked it a duplicate, `screenshot`,
`own_report`, or empty when not known), `original_cvss`,
`original_submitted_at`, `days_behind` (whole days after the original yours
came), `original_state`, Bugcrowd's `original_title`, `original_vrt` and
`original_target`, and `original_versus` (the original's severity against
the one you submitted: `lower`, `same`, `higher`, `none` for an original
rated None, `na` for an unrated one, or empty). When the original is one of
your own reports, `duplicate_of_report_id` names it and the `original_`
fields come from it, `original_bounty` (with `original_bounty_currency`)
included; no platform shows another hunter's bounty. A Bugcrowd report has
`submitted_vrt` and `vrt` (its VRT entry when submitted and now) with
`submitted_vrt_severity`, `vrt_severity` and `vrt_change` (`lowered`,
`raised` or `kept`); on Bugcrowd, `original_versus` compares with
`submitted_vrt_severity` where it's known, else `submitted_severity`.
`severity_agreement` reports how triage treated your severity (`downgraded`
also covers reports closed as informative, and it is empty for reports
closed as not applicable, out of scope or spam). The schema at
`/api/v1/openapi.json` describes each field and the values it takes.
`/api/v1/reports/{id}` returns one report with the same fields plus its
`events` timeline, including synced replies (`author`, `author_role`, `body`,
`external_id`), and when opted in under System › Preferences › Report preferences, its stored
write-up (`body`, `poc`, `impact`, `body_synced_at`).
`/api/v1/reports/analytics` is the Analytics page as numbers (`range`, or
`from` and `to` months); it includes `earned_per_report` and
`earned_per_non_duplicate`, `severity_agreement.not_rated` for not
applicable, out of scope and spam closures, and `duplicate_originals`, which
counts the range's duplicates by how their originals compare, in all, by
platform and by the severity you submitted. Internal platform notes are
never stored or returned.

Each entry of `months` reports `decided`, `duplicates` and `duplicate_rate`
for your reports grouped by submission month in the configured time zone.
The rate is duplicates divided by decisions. New and triaged reports are
pending, while accepted reports are decided even before resolution.
A month with no decisions has a null rate. A month with decisions and no
duplicates has a rate of zero.

These are personal outcomes. The project's separate `facts.known_issues`
and `facts.known_issues_unique` are program-wide counts from the platform.
The stored totals do not identify individual assets, categories or dates.

Target filters: `kind` (wildcards, domains, urls, ips, cidrs, `roots` for
root domains, `all`, or an asset type such as apps, android, ios or hardware), `scope=out`,
`platform`, `bounty=1`, `private=1`, `include_paused=1`, `tag`,
`include_ignored=1`. Programs take `tag` and `ignored=include|only`.

**Freshness.** `/api/v2/programs`, `/api/v2/invites` and
`/api/v2/programs/{platform}/{handle}` are v1's with each number that can be
estimated or that polls refresh (bounty range, scope counts, everything in
`numbers`) as `{value, estimated, source, updated_at}`: `source` is the
platform, `derived` (counted or worked out by HuntDeck) or `manual` (programs
added by hand), and `updated_at` moves only when the value does (null where
it can't be dated). v1 keeps the flat shape. Both give each program
`updated_at` (anything about it changed) and `last_synced_at` (last read from
its platform). The Methodology page says what's an estimate on each
platform. `since=<RFC 3339 time or 24h/7d>` on the program lists keeps
programs changed after it, on targets those added or edited after it.
Program lists and pages, invites and `GET /api/v1/match` send an `ETag` and `Last-Modified`:
send them back as `If-None-Match` / `If-Modified-Since` for a `304` while
nothing changed. Text exports (targets,
`match?format=txt`, the ZAP context) take `comment=1` for a first line
`# generated_at=…` (an XML comment in ZAP's), the rest unchanged; every
export, Burp's and Caido's JSON too, has the time in `X-HuntDeck-Generated-At`.

```sh
curl -s -D h.txt "http://127.0.0.1:8080/api/v2/programs?since=7d" -o programs.json
curl -s -o /dev/null -w '%{http_code}\n' -H "If-None-Match: $(sed -n 's/^[Ee][Tt]ag: //p' h.txt | tr -d '\r')" \
  "http://127.0.0.1:8080/api/v2/programs?since=7d"   # 304 until something changes
curl -s "http://127.0.0.1:8080/api/v1/targets?kind=wildcards&since=24h&comment=1"
```

## Scope validation

`POST /api/v1/scope/validate` reviews an existing inventory against **one**
program. It reads one local snapshot. It never polls a platform, checks a
remote host, starts a task, or stops one.

```json
{
  "program": "fake/acme",
  "hosts": ["app.example.com", "https://shop.example.com/account"],
  "max_age_seconds": 3600
}
```

Use the original `platform/handle`. The body can contain 1–5,000 hostnames,
IPs or HTTP(S) URLs, up to 4 MiB. The optional age limit is 1–31,536,000
seconds. Omitting it imposes no age limit. An unknown project returns 404.
An empty or malformed request returns 400 and an oversized one returns 413.
Public demo installs hide the endpoint.

The response has `all_in_scope` and an ordered `results` array. Every item
retains its zero-based `index`, including repeats. `input` drops query strings
and fragments and is blank for invalid inputs. `program` is the canonical key.
`via` identifies the deciding rule when available. `scope_checked_at` dates
the last successful fetch or confirmation of unchanged scope, never this
request. `removed_at` dates a known withdrawal and is null otherwise.

| Status | Meaning |
| --- | --- |
| `in_scope` | The current local rule includes the item. Only this status sets `in_scope` to true. |
| `excluded` | An active exclusion applies. An in-place reversal can have a withdrawal time. |
| `removed` | A former inclusion matched and no current rule does. |
| `review` | A narrower inclusion disappeared while a broader one remains, or a rule needs query-specific review. |
| `unknown`, `invalid` | No matching grant, or no unambiguous input to check. |
| `sync_failed` | A scope request failed after the last check. The saved snapshot cannot establish a current grant. |
| `unchecked`, `unavailable`, `stale` | No confirmed check, platform access lost, or older than the requested limit. |
| `program_removed`, `not_open`, `pending_invite`, `terms_pending` | The listing was withdrawn, the program is not open, or access remains pending. |

A failed fetch cannot establish a withdrawal. Check the timestamp even on
an otherwise positive answer. See [revocation notifications](notifications.md#scope-withdrawals).

Program details distinguish `scope_snapshot` values `recorded`, `empty`,
`unchecked`, `sync_failed`, `unavailable`, `private_unavailable` and `stale`.
The age indication uses the configured full sync interval when enabled.
`scope_failed_at` records an outstanding fetch failure separately from
`scope_checked_at`. The validation endpoint retains its caller-specified
age limit.

## Payment evidence

The amount objects in `payout_evidence` have an `observation` of `unknown`,
`zero`, `positive` or `negative`. The source and method remain independent.
`rewarded_reports_known` distinguishes a published count of zero from a
missing count. Missing `first_response_hours` is null.

Program and invite lists and program details in v1 and v2 include three
fields. Their meaning stays the same in the MCP results.

| Field | Interpretation |
| --- | --- |
| `payout_confidence` | `high` requires a positive non-estimated 90-day amount, a supported currency and public statistics captured in the last seven days. `medium` covers weaker evidence including old figures, estimates, published averages, rewarded counts and individual awards. `none` means no positive evidence here. |
| `paid_source` | `actual` when a reported amount is known, `estimated` when only estimated amounts are available, or `actual` when only awards, their count or a published average are confirmed. `table` means only an advertised table or listing. No evidence gives null. |
| `last_paid_at` | Latest observed public award timestamp. Some timelines date only the first award. Acceptance, resolution, disclosure and poll timestamps cannot supply this value. |

Program details include `payout_evidence` even with the default MCP projection.
`advertised` contains only the reward table or listing range. The historical
`paid_90d` and `paid_total` each carry their own value, currency, source and
calculation method. One can be estimated while the other is observed.
An unknown value and its source are null. A published zero stays zero.
`stats_captured_at` and `stats_status` describe that snapshot, independent of
the time HuntDeck last checked scope. Estimates extrapolate saved totals or
multiply a reported average by a count. There is no forecast or calibrated
prediction interval.

`rewarded_reports` is the platform's own count when provided.
`observed_paid_reports` counts individual paid reports visible in the stored
public feeds, including hidden amounts. The same report appearing first in
activity and then in disclosures counts once. `by_severity` groups those
reports in the program's currency. Each row gives `paid_reports`,
`amounts_shown`, `average_bounty` and `max_bounty`. Only visible amounts
enter the average and maximum. Both are null when every amount is hidden.
An empty array means no individual paid reports were observed. This can
happen even when the platform publishes a total. The existing
`program_stats.by_severity.reports` counts **resolved** reports.

## Program answers

`GET /api/v1/programs/{platform}/{handle}` (and `/api/v2/programs/{platform}/{handle}`) returns `rules`: what a tester must do, quoted from the policy where it states it. Both also include `testability`, the deterministic v8 preflight assessment (`policy_known`, `auth_testing_banned`, `ai_agents_banned`, `policy_no_automation`, `temporary_bounty_pause`, `self_signup_mentioned`, `phone_or_otp_required`, `manual_coupon_or_request`, `paid_plan_required`, `sandbox_or_api_docs`, `captcha_or_bot_block`, `account_access`, `two_account_ready`, `verdict`, `ready`, `effective_in_scope`, `new_roots_90d`, `staging_only_scope`, `verified_payout_90d`, `zero_valid_history`, `artex_ready`, `authorized_hosts_and_paths`, and `authorized_roots`). For ARTEX preflight, filter candidates via `/api/v1/queue?artex=1` first, then verify the chosen target's concrete host and path against `authorized_hosts_and_paths` (exact single domains such as `api.sub.acme.example`, path-scoped URLs such as `app.acme.example/v2`, and wildcards such as `*.suite.acme.example`); `authorized_roots` holds non-shared wildcard suffixes only (such as `suite.acme.example`), so never require a single-domain target's apex to appear in `authorized_roots`. Always run `/api/v1/queue?artex=1` before checking `authorized_hosts_and_paths`, because `authorized_hosts_and_paths` includes all authorized web/API scope entries including static download paths (such as `downloads.acme.example/ext/latest.xpi`) that ARTEX must not select directly. When a model has read that policy (`huntdeck ai-extract`, or the button in Settings), the same answer carries `ai_rules` with `ai_model` and `ai_read_at`: a paraphrase to check against the quotes, never a replacement for them.

#

A script can present a token instead of a browser session:

```sh
curl -s -H "Authorization: Bearer $HUNTDECK_TOKEN" https://huntdeck.example/api/v1/status
```

Mint one on the API page, or `POST /api/tokens` with `name=`; revoke with `POST /api/tokens/revoke` and the token's `id`; rotate with `POST /api/tokens/rotate` (same `id`: the secret is replaced in place, keeping the name and history); delete a revoked row with `POST /api/tokens/delete`. Only its SHA-256 is stored, so the token is shown
once; revoking it takes effect on the next request and touches nothing else.
The API page also supports bulk maintenance with repeated `id` fields: `POST /api/tokens/revoke-bulk` revokes selected live tokens, and `POST /api/tokens/delete-bulk` removes selected revoked rows while leaving live tokens in place until they are revoked.
A token grants exactly what the access password grants — it is the same gate,
not an account, and there are no scopes or roles.

## The hunt queue (`/api/v1/queue`)

HuntQueue is a relative target-priority score, not an hourly earnings estimate or
proof that entry requirements have been met. The server scores every eligible
candidate before keeping a bounded, program-diverse head. Current program/scope
eligibility is checked again when reading rows and counts.

```sh
curl -s "http://127.0.0.1:8080/api/v1/queue?limit=5&one=1"
curl -s "http://127.0.0.1:8080/api/v1/queue?ready=1&one=1"
curl -s "http://127.0.0.1:8080/api/v1/queue?artex=1&one=1&limit=5&explain=1"
curl -s "http://127.0.0.1:8080/api/v1/queue?program=bugcrowd/example&scanned=no&explain=1"
curl -s "http://127.0.0.1:8080/api/v1/queue?limit=50&offset=50"
```

| Parameter | Meaning |
|---|---|
| `limit`, `offset` | 1–100 rows (default 20), and rows to skip after filtering and optional per-program selection |
| `program` | one non-empty `platform/handle` reference; malformed or repeated references are rejected |
| `platform`, `kind`, `added` | one platform, one asset kind, or a window such as `7d`; invalid windows return 400 |
| `paying` | only targets on programs that pay bounties (the existing program-level filter) |
| `bounty` | only currently bounty-eligible targets on paying programs |
| `ready` | stored metadata meets the current criteria |
| `artex` | stored metadata meets the ARTEX criteria |
| `one` | each program's best matching target, selected before pagination |
| `scanned` | `yes` for already handed over, `no` for not handed over; other values return 400 |
| `explain=1` | factor `value`, `weight`, `effect`, `known` and optional `samples`; public-factor samples count comparison programs, personal samples count reports |

`paying`, `bounty`, `ready`, `artex` and `one` accept `1`, `true` or `yes`. Rows include `name`, `platform`,
`handle`, `kind`, `value`, `metadata_ready`, `egress_verified`, `ready`, `artex_ready`,
bounded `score` and explanations. `ready` is a compatibility alias for
`metadata_ready`. Both this and `artex_ready` are based on stored metadata.
Network access and login remain unverified. `egress_verified` is null when
unknown, including in `gated`. `computed_at` dates the
saved score; `total`, `limit`, `offset` and `has_more` describe the filtered list.
All factor effects multiply back to `score / 100` (within rounding); personal
history is a separate multiplier, not an extra percentage of the six weights.

`gated` and `gated_total` use the same filters. `gated_available=false` means this
additional evidence could not be read, not that there are no blockers. They
explain known blockers among stored candidates, not every inaccessible program.
`coverage_available` and `coverage` describe the last build: candidates considered,
programs represented, retained rows, below-floor exclusions and capacity truncation.
When available, `coverage.source` identifies the exact HuntScore day, model,
preset, capture time and generation used by the queue build. Rows, pagination,
blockers and coverage are read from one database snapshot, so a concurrent rebuild
cannot mix their results. A rebuild whose source changes retries a bounded number
of times and preserves the previous complete queue if the source does not settle.

`evaluation` distinguishes unavailable metadata from unvalidated evidence. It
reports current model/preset, raw and paired history days, incompatible/legacy
days and completed versus still-maturing 90-day windows. `paired_days` counts
dates with both histories. Only compatible pairs contribute to `immature_days`
or `mature_cuts`. Each new queue snapshot retains its source scores independently
of later chart updates. Completing a window makes historical comparison possible.
The status remains `unvalidated` because outcome feeds cannot establish every
negative result or provide a complete payout ledger.

```sh
huntdeck queue --program bugcrowd/example --one --scanned no --explain
huntdeck queue --platform intigriti --bounty --added 7d --fresh
```

## Account and sync health

`GET /api/v1/accounts` shows the nine built-in platforms, including accounts
without stored programs. Use `?platform=bugcrowd` to narrow the result.
This private endpoint reads the current process and saved data without
contacting a platform or 1Password. Public demo instances return 404.

- `state` follows Settings. `last_sync_ok` is recent historical evidence.
  `connected` uses live credential or session evidence. `sign_ins` separates
  API and website checks. A null time means there is no observation.
- `polls` shows the latest outcome by mode. `warning` indicates a successful
  primary listing with a secondary error. The same counters are available
  in `/api/v1/status`. Older full and web attempts retain their own timestamps.
- `web_sync` is null for accounts without a separate website sync. Otherwise
  it reports the independent switch and interval in seconds. A disabled
  schedule can retain an old failed attempt in `polls`. Regular polling and
  personal report sync have separate switches.
- `reports.stored` includes manual and previously removed reports. `manual`
  and `gone` give those counts separately. `last_read_at` is the scheduler's
  read clock. `last_result` is `ok`, `partial`, `failed` or `unknown`.
  `last_attempt_at` records the last finished attempt. `last_complete_at`
  advances only for a complete listing without fetch errors. Details can
  still be paged over multiple syncs. Historical reads without recorded
  outcomes remain unknown.
- `standing` contains the most recent saved numeric profile metrics and
  `captured_at`. `standing_failed_at` records an outstanding retrieval
  failure until a successful capture. Each platform defines its own report
  count, which can differ from HuntDeck's stored rows.

`GET /api/v1/reports/analytics?platform=bugcrowd` filters before computing
totals, currencies and rates. `GET /api/v1/reports?program=42` filters by
the local numeric program ID.

## Report reviews

`GET /api/v1/reports`, `/reports` and `/reports.csv` share the following
filters. The API defaults to all reports. Filters apply before pagination.

| Filter | Meaning |
| --- | --- |
| `since` | Submission time |
| `updated_since` | Local report update, including a review |
| `last_activity_since` | Platform activity, excluding unknown timestamps |
| `rejection_reason` | Case-insensitive substring of category or official reason |
| `reopened` | Boolean for qualifying reopenings, excluding routine post-closure activity |
| `needs_retest` | Boolean, a pending review, a new reopening or one of the supported review categories |
| `status` | Additional views `needs_retest`, `reopened`, `reopened_then_rejected`, `retested` and `post_closure_activity` |

Use RFC 3339 or a relative duration such as `7d` for time filters. The last
two booleans take `true` or `false`. CSV includes feedback and review fields
by default or with `cols=state` or `cols=feedback`.

`GET /api/v1/reports/{id}` returns `rejection_category`, `rejection_reason`,
`triage_mode`, rating data, `rejection_history` and `retest_history`. When
`feedback_historical` is true the displayed rejection is a previous decision.
The original `platform_state` is independent of `state`, `reopened_at`,
`reopened_source`, `reopened_reason`, `last_decision_at`, `decision_source`
and `rejected_again_at`. Unknown timestamps are null. The source is `platform` for an explicit reopening or a dated transition out
of a terminal state, or `program_request` for a direct public request for
additional material on that report. A repeat rejection requires a later
dated rejection. Current duplicates and spam are excluded from automatic
reopening and review. An explicit local work record remains visible.

Routine replies, assignments and updates to the listing clock are available
via `status=post_closure_activity`. Rows include `post_closure_activity`,
`post_closure_at`, `post_closure_reason` and `post_closure_confidence`
(`low` when present). This signal alone never sets `needs_retest`. A report
can have both an earlier formal reopening and activity after a later closure.

Each event retains `kind` and exposes `event_type`, source and available
attachment metadata. GObugfree page transitions can carry the original
`platform_label` even if the destination is unknown. A same-minute
submission mirror is shown once, preserving the precise submission time. Internal notes and download links are excluded.

`POST /api/v1/reports/{id}/retest` appends a local record. Send the current
`retest_revision` (zero initially) with `retest_status`. Choose `pending`,
`in_progress`, `skipped`, `blocked` with `blocked_reason`, or `completed`
with `retest_outcome`. Outcomes are `overturned`, `upheld`, `verified`,
`not_reproduced` and `inconclusive`. A completed record defaults to server
time if `last_retested_at` is omitted. Use an RFC 3339 timestamp for a
known time, or explicitly send `"last_retested_at": null` for an undated
completion. `retest_recorded_at` is the local write time. `has_retest`
and the `retested` filter include all reports with a completed record,
including ones with an unknown completion time. Optional fields are
`artex_finding_id`, `artex_task_id`, `target_version`, `evidence_ref`,
`hours_spent` and `result_summary`. Each revision is a full work record.
A stale revision returns 409. This route never contacts a platform or task
runner.

`GET /api/v1/reports/{id}/evidence?format=json` or `format=markdown` returns
a redacted history. It retains known status labels, a fixed vocabulary of
reason fragments, event times, attachment counts and changed write-up
sections and lengths by version. Names, identifiers, arbitrary free text,
URLs and attachments are omitted. The first version is the oldest local
copy available. Clearing stored write-ups also removes the version history.

The `reviews` object on `GET /api/v1/reports/analytics` uses the same
submission cohort as the rest of the page. It counts distinct reports,
shows the top five categories per program, compares explicit severity pairs
and reports time samples, means and medians for dated decisions. `reopened`
includes `program_requests`. `post_closure_activity` and `retested` are
separate counts. The legacy `inferred_reopenings` count is zero. The two
rates use reports whose latest record explicitly says `overturned` or
`upheld`. Without such records both rates are null.

## 1Password (`/api/v1/1password/*`)

1Password status and binding verification endpoints return `Cache-Control: no-store`
and never expose raw tokens, field values, TOTP codes, or Environment secrets.
On read-only copies (`HUNTDECK_READ_ONLY`), they are unavailable. See
[docs/1password.md](1password.md) for the full integration guide.

- `GET /api/v1/status` includes the optional provider summary.
- `GET /api/v1/1password/status` returns local readiness, configuration
  flags, binding counts and redacted startup errors. The original
  `connected` flag describes the loaded client. Use `state` for pending
  configuration changes or startup errors.
- `POST /api/v1/1password/verify?platform=bugcrowd` reads only Bugcrowd's
  vault bindings. Omitting the selector checks all saved settings and
  notification references. Put the selector in the URL and leave the body
  empty. Invalid selectors return 400. This operation consumes provider quota.

```sh
curl -s "http://127.0.0.1:8080/api/v1/1password/status"
curl -s -X POST "http://127.0.0.1:8080/api/v1/1password/verify?platform=bugcrowd"
```

## Metrics (`/metrics`)

The process exposes Prometheus counters — `huntdeck_uptime_seconds` and
`huntdeck_requests_total{route,status}` — in the exposition format. It sits
behind the same access password as every other page, so a scraper needs a
session; that is deliberate: the route list is not something to hand an
unauthenticated network.

```sh
# with the password in a jar, then:
curl -s -b jar.txt "http://127.0.0.1:8080/metrics" | head -5
```

## Command line

The same data from inside the container (`docker compose exec huntdeck /huntdeck …`):

```sh
huntdeck status                       # what's stored, recent polls
huntdeck export wildcards             # *.example.com, one per line
huntdeck export domains --bounty      # only bounty-eligible scope on paying programs
huntdeck export domains --private     # only your private programs
huntdeck export domains --oos         # out-of-scope list, for filtering
huntdeck export wildcards --tag focus # only programs you tagged "focus"
huntdeck match https://app.example.com/login   # which programs cover this, in or out?
subfinder -d example.com -silent | huntdeck match -       # print only the in-scope hosts
huntdeck match -all - < hosts.txt     # every host: in, out or none, with its programs
huntdeck changes --since 72h          # new programs, invites, scope added/removed
huntdeck score -n 25                  # rescore now and list the top HuntScores
huntdeck poll --limit 20              # poll now (only the first 20 programs)
huntdeck poll --platform bc --refetch-scope   # download every scope now, even unchanged ones
huntdeck stats security               # fetch a HackerOne program's stats now (--platform for others)
huntdeck reports --platform h1        # read your own reports now (prints counts, never titles)
huntdeck seed export /data/seed-out.db.gz   # public programs' data, for a new install to start from
huntdeck seed import /data/seed.db.gz       # load one into a new, empty install
```

```sh
docker compose exec -T huntdeck /huntdeck export wildcards | sed 's/^\*\.//' | subfinder -silent
```

Exports skip paused and closed programs unless you pass `--include-paused`.
A wildcard `*.example.com` covers subdomains, not `example.com` itself. Always
check the program's rules before testing.

## Exports of the filtered lists

Every list exports what its filters match, not the page of them. Scripts can
call these directly; each answers `Cache-Control: no-store`, and the pages'
copy and download links use the same URLs.

| Export | URL | One line is | Stops at |
|---|---|---|---|
| Scope entries | `/programs/{platform}/{handle}?tab=scope&format=txt` | an identifier | none (ignores the page's 1,000-row cap) |
| Targets | `/api/v1/targets?kind=domain&…` (text by default) | an identifier | none on your own copy; 5,000 on a read-only one |
| Disclosed reports | `/disclosed?…&format=txt` | a report URL | 5,000, and the page says so |
| Changes | `/changes?…&format=txt` | `date<TAB>program<TAB>what happened<TAB>asset` | 5,000 |
| Programs | `/api/v1/programs?format=csv` | a CSV row, every column | none |

```sh
# a program's in-scope entries added in the last week
curl -s 'http://127.0.0.1:8080/programs/hackerone/fiserv?tab=scope&show=in&since=7d&format=txt'

# domains as text (add format=json for the structured list)
curl -s 'http://127.0.0.1:8080/api/v1/targets?kind=domain&bounty=1&download=1' -o domains.txt

# the last month of scope changes, one a line
curl -s 'http://127.0.0.1:8080/changes?group=scope&since=30d&format=txt'

# programs as a spreadsheet
curl -s 'http://127.0.0.1:8080/api/v1/programs?format=csv&platform=hackerone' -o programs.csv
```

The parameters are the page's own: scope takes `show`, `type`, `q`, `since`
and `order`; changes takes `platform`, `group`, `scope`, `change`, `since`,
`bounty`, `sort` and `rev`; disclosed takes `platform`, `severity`, `weakness`,
`cve`, `since` and `sort`. Targets takes its own filters, and `download=1`
names the file `<kind>s.txt`.

### Programs as a spreadsheet

`GET /api/v1/programs?format=csv` answers the same filters as the JSON list,
but as the page's export: `text/csv`, one row per matching program, every
column, no paging (`cols=` narrows the columns exactly as the page's column
picker does — `hunt`, `bounty`, `ptotal`, `paid90`, `received`, `resolved`,
`response`, `scope`, `hunters`, `new30`, `launched`, `changed`, `disclosed`,
`req`; `platform`, `handle` and `name` always lead). `/api/v2/programs` takes it
too.

```sh
curl -s 'http://127.0.0.1:8080/api/v1/programs?format=csv&platform=hackerone&sort=paid90' -o programs.csv
```
