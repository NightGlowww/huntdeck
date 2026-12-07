# HuntDeck decision quality and experience strengthening

Status: v1.11.0 passed the complete quality gate, visual acceptance and warm-performance checks, based on v1.10.7. The existing Stats cold-read overrun remains documented below. This work covers the complete path from
discovering a program to choosing an actionable target, rather than a visual-only
refresh. Findings below must be reproduced against current code before changes
are kept.

## Outcomes and observations

| Area | Required outcome | Evidence |
| --- | --- | --- |
| HuntScore | Comparable, deterministic scores; missing, stale or incomparable inputs cannot masquerade as strong evidence | Counterexamples, monotonicity/boundary tests, platform/currency and confidence checks |
| Recommendations and HuntQueue | Eligible targets remain reachable; a single large program cannot silently consume the candidate budget; filters and explanations agree across UI/API | Controlled candidate fixtures, diversity/coverage measurements, API/UI contract and pipeline regression checks |
| Evaluation | Comparisons use the same historical cuts and observable outcomes, without intraday look-ahead, stale snapshot members or immature-window claims | Snapshot replacement tests, matched-cut tests, outcome-window/currency tests and an honest CLI report |
| UI and UX | A hunter can see why an item is recommended, its uncertainty, what blocks action, and the next useful action | Real rendered dashboard/queue/program flows, Chinese/English, mobile/desktop, empty/error states |
| Operations | Ranking changes remain reproducible and affordable; the deployed result matches the release | Required quality checks, data-backed latency/rebuild measurements, release/version/smoke verification |

## Working sequence

1. Inspect the current scoring, candidate selection, history, UI and live aggregate
   coverage. Keep private identifiers and credentials out of reports and fixtures.
2. Reproduce correctness failures before adjusting ranking policy. Establish
   bounded behavior for missing evidence, comparison populations and selection
   budgets. Preserve the independent program score alongside target priority.
3. Implement the evaluation corrections, scoring/recommendation improvements and
   matching UI explanations as one consistent release. Keep API, CLI, methodology
   and scanner handoff semantics aligned.
4. Prove new guards fail against their counterexamples, then run focused and full
   checks, visual acceptance and performance measurements. Release and verify the
   running build only after these checks pass.

## Evidence limits

Historical bounty capture is a ranking proxy, not a hunter's expected personal
earnings or a measured hourly return. Public report coverage varies by platform.
New weights must not be justified by an immature, unmatched or currency-mixed
backtest. Where there is insufficient outcome history, the interface and CLI must
say so; deterministic correctness improvements do not establish revenue uplift.

## Verified failures corrected

- The backtest adds HuntScore capture for every score day, but queue capture only
  for days with queue rows, then labels the aggregate as a shared-day comparison.
- Daily queue snapshots upsert their new head without removing former members;
  the resulting historical set can contain targets that were never top-ranked
  together.
- Daily scores are updated throughout a day, while the backtest starts outcomes
  at that day's midnight. The outcome window can precede information in the score.
- The queue's history progress reads HuntScore days, rather than the availability
  of comparable queue history and completed outcome windows.

Additional reproduced failures covered by this upgrade include stale eligibility,
targets borrowing unsupported program reward ceilings, large-program candidate
starvation, approximate per-program pagination, unknown data treated as observed
zero, unbounded personal multipliers, scope export/filter drift, and selected
handoffs losing project attribution. Regression tests use synthetic fixtures;
mutation runs restored the failures and were rejected.

The candidate universe remains the dated recent/newly accessed targets materialized
by HuntScore, not the entire scope inventory. Stable programs remain available in
HuntScore picks and the Programs/Targets views. Outcome feeds do not certify complete
negative labels, so the application continues to show unvalidated status rather than
turning snapshot availability into a claim of improved earnings.

Final-source browser acceptance passed 296 checks across Chinese/English, mobile/desktop, empty/error states and selected-target return flows, with no failures or skips. Scope copy/filter lifecycle passed another 50 checks. All fixtures were synthetic, with no external requests or scan creation.

The VM preflight covered 28 routes, all returning 200 and all within warm budgets. Stats cold load improved from 1764.8 to 1088.2 ms but still exceeds the 900 ms budget; the cold gate failed honestly. This existing limitation is documented in [performance.md](../performance.md). The complete `make check` passed: all 398 Web tests/examples/fuzz seeds and all other packages with the race detector, formatting, vet/lint, vulnerability reachability, interface translation and shell failure gates. The deployment guard passed 20 scenarios across both deployment modes. Production verification must compare the running version and commit to the release tag; it is recorded with the published release.


## Final integration findings

- Real browser acceptance caught score details squeezed into a fixed score column,
  lost return context from the requirements link, and integer/string formatting
  errors. These were reproduced and corrected; factors now expand in the reason
  area without horizontal overflow.
- VM preflight exposed the existing Stats cold-read gap and residual queue count
  overhead. Query scopes were separated, repeated queue classification combined,
  and bounded independent Stats reads plus complete batched day series were measured
  against unchanged budgets. The remaining Stats cold-read overrun is explicit;
  local results are not substituted for VM evidence.
- A writer-lock replay found that a queue could inherit newer source metadata than
  its actual inputs, and an API replay mixed pagination across rebuilds. These are
  corrected with consistent read snapshots and source-provenance validation. Real
  writer-lock and in-transaction rebuild replays passed, including equal-timestamp
  generation changes, bounded retries, empty runs and reader recovery.

The deploy guard now refuses recreation when active polls remain or observation fails. It authenticates against loopback HTTP and uses the store-owned, read-only complete poll census, including the separate single-program lease. No poll settings are changed. Both real deployment-script paths were exercised against idle, busy, hidden-busy and failed-observation fixtures; forcing the guard to accept an active fixture was detected.

Linux CI stopped the v1.11.0 candidate before deployment: a Go proxy fallback
list containing `|` was interpreted as a remote shell pipeline in full-deploy
mode. v1.11.1 quotes each build argument separately. The gate now supplies that
configuration explicitly and checks the arguments Docker receives. The failure
was reproduced on the actual Linux CI host; all 20 scenarios passed after the
fix, and reverting the deploy script made the gate fail again. Ranking and UI
code, and the performance evidence above, are unchanged by this patch.

## `huntscore-v3` and `huntqueue-v3`

This revision strengthens ingestion baseline integrity and refines target-level prioritization so synthetic fixtures like `example.com` / `*.example.net` cannot masquerade as fresh or confirmed high-payout surface due to missing provenance:

- **Ingestion baseline & timestamp provenance (`huntscore-v3`)**:
  - An initial empty sync no longer closes the baseline window; the first populated scope snapshot establishes the baseline (`TestEmptyFirstSyncStillBaselinesFirstPopulatedScope`), and key migrations preserve `added_at` without emitting synthetic `scope_added` events (`TestRekeyPreservesAddedAtWithoutFakeScopeAdded`).
  - Signing in to a platform after public listings are already stored does not rewrite existing private programs or scope as newly added (`TestFirstSignInAfterPublicListingDoesNotMarkExistingPrivatesNew`), and migration 0087 repairs historical initial-batch contamination (`TestMigration0087RepairsInitialBatchContamination`).
  - Known program launch dates take precedence over discovery dates when scoring freshness, 31–90 day scope additions remain visible in summaries when the last 30 days are quiet, and short tracking windows emit explicit honesty reasons (`Tracked for N days; older scope changes unknown`) instead of claiming older scope stability.
- **8-factor ranking & reward/surface evidence (`huntqueue-v3`)**:
  - HuntQueue updates from 7 to 8 multiplicative factors (geometric mean of `Quality 28%`, `Money 24%`, `Speed 14%`, `Duplicates 14%`, `Freshness 10%`, `Surface 5%`, `Readiness 5%`, multiplied by `Personal prior`).
  - `Money` distinguishes uniform or target-matched reward tables from unconfirmed multi-tier program ceilings so a single `*.example.net` tier cap is not attributed across unverified targets.
  - `Surface` encodes attack-surface breadth in deterministic order: `wildcard > cidr > mobile apps > domain > ip > url`.
