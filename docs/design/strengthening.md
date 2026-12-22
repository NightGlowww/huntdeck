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

## `huntscore-v4` and `huntqueue-v4`

This revision stops a quiet-looking number from standing in for a quiet program, and stops an advertised ceiling from standing in for money paid:

- **Competition (`huntscore-v4`)**: up to four signals, each ranked within the platform for the scope's size: submissions in 90 days, accepted reports in 90 days, hunters, and historical saturation. They combine as a soft maximum, `0.70 × the busiest + 0.30 × the weighted average`, so one crowded signal is not averaged away. A mature program with 0–3 accepted reports is floored at 50% crowded (the reason says that few accepted reports alone does not confirm low competition), and a part under 25 multiplies the overall score by `0.70–1.00`. The unknown part score is `35`, not 45, so a known-but-poor number can still beat no data. Small cohorts shrink toward 0.5 (two phantom peers).
- **Payout (`huntscore-v4`)**: observed payouts outweigh advertised amounts. A top bounty with no payout history keeps 35% of its ranking and 65% of the unknown score, `×0.65` more when mature with no rewarded reports; a mature program with no payouts in 90 days is `×0.65`; high-and-critical-only tiers are `×0.85`. Triage time joins first response and validation in the response part.
- **Queue weights (`huntqueue-v4`)**: `Quality 24%`, `Money 22%`, `Duplicates 16%`, `Speed 12%`, `Freshness 10%`, `Readiness 9%`, `Surface 7%`, times `Personal prior`.
  - `Duplicates` combines disclosures, 90-day reports, hunters and known issues (`0.70 × busiest rank + 0.30 × mean rank`); `Speed` ranks within a platform *and* a basis (accepted median, triage, validation or first response), and the reason names the basis.
  - `Money` blends the best case 50/50 with the typical payout, and applies the high-only tier and zero-recent-payout dampeners.
  - Personal history merges `my_reports` with `program_user_stats` without double counting, shrunk with `priorWeight = 4`. `researcher_stats` makes the queue Signal-, ID- and quota-aware: an unmet Signal minimum multiplies readiness by 0.35 (reason: `below minimum signal %s: trial reports only`), and unmet mandatory ID verification or an exhausted report quota gates the target.
- **Interface**: the new reasons and compact pills (`Signal < %s`, `High/Crit only`, `$0 / 90d`, `~%sd validate`, `%s hunters / %s`, `You: %s/%s`, ...) are in the Chinese catalog; `TestQueueReasonsAreTranslated`, `TestParameterisedQueueReasonsAreTranslated`, `TestHuntScoreStaticReasonsAreTranslated` and `TestQueueTagsV4Pills` hold them. The methodology pages describe both models.

## `huntscore-v5` and `huntqueue-v5`

This revision adds deterministic testability pre-flight assessment (`internal/testability`), deduplicates repetitive scope fan-out, and rebalances ranking around what a hunter can actually test today:

- **Four failure modes corrected**:
  1. **Un-testable or policy-blocked targets ranked highly**: programs forbidding authenticated testing, AI agents, or automation, or requiring manual coupons, SMS OTP, or paid plans previously scored alongside open self-signup SaaS/API targets. `internal/testability` classifies `AccountAccess`, `TwoAccountReady`, `Verdict` (`go`, `verify_first`, `low_priority`, `no_go`), and `Ready` directly from policy text, held credentials, and scope metadata (without false-positiving on rate-limit guidance, report-quality clauses, or platform email aliases). `auth_testing_banned` gates web/API targets while exempting `source` and `smart_contract`.
  2. **Scope inflation from regional shards and redundant hosts**: `testability.EffectiveInScope` collapses repetitive regional/subdomain fan-out (bounded to `<= rawInScope`). `huntscore-v5` applies `EffectiveInScope` in `scopeSurface`, `1/sqrt(n)` per-apex freshness decay and `0.25×` discounts for wildcard-covered/regional non-new-root entries, and guards the `NewAt` launch fallback when older scope (`>7d`) or `TotalReports >= 10` exists. `huntqueue-v5` discounts regional shards (`0.45×`) and wildcard-covered domains/URLs (`0.65×`), boosts rich business surfaces (`1.15×`, capped at `0.92`) and new roots (`1.20×`, capped at `1.0`).
  3. **Stale/inflated headline bounties and low-yield traps**: `topMetric` ignores stale high `StatsTopBounty` when the active reward table is capped at `<= $100`, `TemporaryBountyPause` is active, or `listedTop <= tableMax && v > 10 * tableMax`. `huntscore-v5` payout weights shift to `top 0.15 / paid90 0.45 / avg 0.40`, with `0.25×` on paused/`<= $100` USD caps and `0.78×` on `$100k/$250` headline skew; `competition` adds a low-acceptance-yield trap (`< 12%` on `>= 15` total or `>= 50` 90-day reports, flooring crowding at `0.78`) and a public fortress penalty (`-12`). In `store/queue_rewards.go`, `queueReward` prefers observed `AvgBounty` in USD (`min(value, avg)`) when `maxCap >= 3` instead of relying only on table midpoints, and `huntqueue-v5` blends `0.35/0.65` when `PayoutUSD >= 15 × TypicalPayoutUSD` plus `0.25×` during temporary bounty pauses.
  4. **Missing actionable readiness filter and stale model boot**: migration `0104_hunt_queue_ready.sql` persists `hunt_queue.ready` from `huntqueue.IsReady`. The `ready` filter is exposed consistently across CLI (`--ready`), REST API (`/api/v1/queue?ready=1`), MCP (`huntdeck_queue`), and Web UI (`Ready to test`), never falling back to unfiltered rows when empty. `cmd/huntdeck/serve.go` checks `LatestScoreRun` so upgrading from `huntscore-v4` to `huntscore-v5` refreshes scores and the queue immediately on boot.
- **Queue weights (`huntqueue-v5`)**: `Readiness 22%`, `Duplicates 20%`, `Quality 18%`, `Money 14%`, `Freshness 11%`, `Surface 9%`, `Speed 6%`, times `Personal prior` (now with optional hunter archetype fit from valid `my_reports`: `+6%` capped at `0.95` on matching auth/access/API targets, `-10%` floored at `0.45` on high-friction mismatches).

## `huntscore-v6` and `huntqueue-v6`

This revision closes remaining ranking leaks around same-batch wildcard/new-root inflation, severe low-yield swamps, micro-average bounty traps, internal/third-party surfaces, small-cohort noise, and loose `Ready` access fallbacks (using synthetic `example.com` / `example.net` / `acme.example` fixtures):

- **Surface classifiers (`internal/testability`)**: adds `IsInternalOrNonRoutable` (RFC 1918/4193/6598/TEST-NET/loopback/link-local/multicast IPs & CIDRs and `.internal`/`.local`/`.corp`/`.lan`/`.home.arpa` suffixes, skipping `.example*`/`.test` and non-web kinds), `IsThirdPartyStoreOrRepoHost`, `IsSharedMultiTenantApex`, and broadened `IsRegionalShard` cloud-region matching. `IsRichBusinessSurface` excludes internal and third-party surfaces, and `Assess.Ready` now equals `Verdict == VerdictGo`.
- **Freshness & wildcard precedence (`huntscore-v6`, `internal/store`)**: `fresh` sorts entries deterministically (wildcards first, then `AddedAt` ascending, then identifier) and applies `1/sqrt(n)` per-apex decay to *all* entries sharing an apex including new roots, with strict precedence `InternalNetwork (0.25×)` > `ThirdPartySurface (0.30×)` > `CoveredByWildcard || RegionalShard (0.25×)` > `NewRoot (1.5×)`. Exact suffix-based `readWildcardRules` / `isCoveredByWildcard` replace coarse apex matching so `*.sub.example.com` covers `a.sub.example.com` without falsely covering `other.example.com`, and `qualifiesAsNewRoot` excludes wildcard-covered, internal, third-party, and shared multi-tenant apexes.
- **Severe low-yield swamp & dampeners (`huntscore-v6`)**: `competition` adds a severe swamp tier (`<5%` yield at `>=30` total or `>=100` 90d reports, or `<10%` at `>=400` 90d reports, falling back to `Accepted90d` when `Resolved90d` is nil), flooring crowding at `0.90` with a `-6` penalty. Overall HuntScore widens the crowding dampener to `<35` (`0.55–1.00`) and adds a bounty-only low-payout dampener (`<25` -> `0.75–1.00`). `TargetScore` adds crowding (`<35` -> `0.62–1.00`) and `TemporaryBountyPause` (`0.40×`) dampeners plus `programValue` adjustments without double-penalizing VDPs.
- **Micro-average payout traps (`huntscore-v6` & `huntqueue-v6`)**: `payout` uses `store.USDValue` to catch `avgUSD <= $100` with `topUSD >= 20× avgUSD` (`0.45×`, `"Micro-average payouts despite high headline cap"`), keeping the `0.78×` skew tier above that. `huntqueue-v6` applies `(0.15*money(top) + 0.85*money(typical)) * 0.75` when `typical <= $150 && top >= 40× typical` and emits `"typical payout $%s despite $%s ceiling"` alongside `"pays up to $%s"`.
- **Queue `IsReady`, cohort shrinkage, `queueQuality`, and profile tightening (`huntqueue-v6`, `internal/store`)**:
  - `IsReady` excludes `Fortress`, `LowAcceptanceYield`, `InternalNetwork`, and `ThirdPartySurface`, and never lets `SandboxOrAPIDocs`, `cidr`, or `ip` bypass `!AccessKnown || NeedsAccessReview` (only `HeldCredAccounts > 0 || SelfSignup` passes when access is unknown).
  - `InternalNetwork` applies `readiness ×0.30` and `surface ×0.55`; `ThirdPartySurface` applies `surface ×0.45`; both suppress `NewRoot` and `RichBusinessSurface` boosts while keeping `HandedOff` scoring untouched.
  - Speed and duplicate-crowding cohorts apply Bayesian small-cohort shrinkage (`queueCohortPriorPeers = 4.0`). `queueQuality` requires `>= 50%` component weight for `ProgramKnown` (shrinking sparser scores toward `40`) and dampens by `0.60–1.00` when `Competition < 35`.
  - `matchesHunterAuthAPIProfile` rejects auth-banned, internal, third-party, paid-plan self-signup, non-web/API/mobile kinds, and bare `SandboxOrAPIDocs` without held credentials or `kind == "api"`.

## `huntscore-v7`, `huntqueue-v7` and ARTEX execution readiness

This revision aligns ranking and pre-flight contracts with automated execution readiness (`ARTEX ready`) using synthetic `example.com` / `example.net` / `acme.example` fixtures:

- **Scope-density & USD `isFortress` (`internal/store`)**: replaces raw absolute thresholds with density- and currency-aware evaluation using `validSaturationCountPtrs`, `reports90dFromPtrs`, `EffectiveInScope`, and `USDValue` so large-scope programs are not misclassified as fortresses and non-USD totals are never treated as face-value USD (`TestV7IsFortressScopeDensityAndCurrency`).
- **Testability v7 classifiers & signup detection (`internal/testability`)**:
  - Adds `CaptchaOrBotBlock` (Turnstile, CAPTCHA, DataDome, PerimeterX, Bot Fight Mode), downgrading `Verdict` to `VerdictVerifyFirst` when no credentials are held and surfacing an alert rule in `beforeYouTest` (`TestAssessV7CaptchaAndBotBlock`).
  - Adds `PlatformEmailFlag` (allowing empty-policy programs that declare platform email aliases to unlock `PolicyKnown` and `SelfSignupMentioned`) and broadens self-signup matching with negation and contact-email guards (`TestAssessV7SelfSignupAndGuards`, `TestV7PlatformEmailFlagUnlocksReadyWithEmptyPolicy`).
  - Adds `IsStaticOrContentURL`, `IsStagingOrTestnetTarget`, and `IsWebSocketOnly` surface classifiers (`TestIsStaticOrContentURL`, `TestIsStagingOrTestnetTarget`, `TestIsWebSocketOnly`, `TestIsHTTPWebOrAPISurfaceAndRichSurfaceV7`).
- **`huntqueue-v7` execution readiness & penalties (`internal/huntqueue`)**:
  - Adds `IsArtexReady` requiring `IsReady`, automatable two-account access (2+ held credentials, or self-signup without phone/OTP, manual coupon, paid plan, `NeedsCreds`, or `CaptchaOrBotBlock`), no automation/AI/auth bans, HTTP/Web/API target kind (`wildcard`, `domain`, `url`, `api`), no internal/third-party/regional/static/WS-only/staging-only surface, active paying rewards, healthy competition density, and no 0-valid personal history (`TestV7IsArtexReadyAllGates`).
  - Updates `IsReady` to exclude `CaptchaOrBotBlock` (without held credentials) while allowing fresh new-root or ≤14d targets on fortresses (`TestV7IsReadyFortressAndCaptcha`).
  - Applies 0-valid personal dampening (`×0.82` for 1 submitted report, `×0.70` for 2+) and disqualifies 0-valid history from the auth/API profile boost (`TestV7ZeroValidDampeningAndOrdering`).
  - Applies `readiness ×0.45` (floor `0.06`) for `CaptchaOrBotBlock`, `surface ×0.55` for `StaticOrContent`, `surface ×0.65` for `WebSocketOnly`, `surface ×0.72` for unconfirmed/high-only/staging-only `StagingOrTestnet`, and `money ×1.08` (capped at `1.0`) for `VerifiedPayout90d` with the 5 new reason keys (`TestV7SurfaceReadinessMoneyFactorsAndReasons`).
- **Persistence, API, UI & i18n**: migration `0105_hunt_queue_artex_ready.sql` persists `hunt_queue.artex_ready`; `store.ProgramDetail` and `apiTestabilityJSON` expose `staging_only_scope`, `verified_payout_90d`, `zero_valid_history`, `artex_ready`, and non-null `authorized_roots` (`[]` when empty); `/api/v1/queue?artex=1` and the Queue UI `"ARTEX ready"` chip filter on `artex_ready = 1`; `queueTags` renders compact EN/ZH pills for all 5 v7 reasons (`TestQueueTagsV7Pills`).

## `huntscore-v8` and `huntqueue-v8` (tightened ARTEX gates & scope precision)

Closes execution-readiness false positives and aligns detail, queue, and preflight contracts (synthetic examples only):

- **Static downloads, installers & query-safe matching (`internal/testability/surface.go`)**: expands `reStaticExt` (`.xpi`, `.crx`, `.dmg`, `.exe`, `.msi`, `.pkg`, `.deb`, `.rpm`, `.appimage`, `.apk`, `.ipa`, `.jar`, `.war`, `.bin`, `.iso`, archives, fonts, media), `reStaticPath` (`download`/`downloads`/`dl`/`releases`/`ext`/`installers`/`binaries`/`dist`/`packages`), and `reStaticHost` (`downloads.`/`dl.`/`static.`/`assets.`/`media.`/`files.`/`mirrors.`/`releases.`), evaluates `reStaticExt` and `reStaticPath` strictly on `pathOnly` (no query/fragment false positives), checks binary/static extensions before any API override, handles `kind="api"` alongside `url`/`domain`/`wildcard`/empty in `IsStaticOrContentURL` (`TestIsStaticOrContentURL`, `TestV8KindAPIStaticDownloadExcludedFromArtexReady`), and narrows `reActiveAppToken` to `reAPIEndpointToken`. Expands `sharedMultiTenantHosts` with common cloud/IdP/SaaS domains (`aws.amazon.com`, `cloudflare.com`, `atlassian.net`, `okta.com`, `auth0.com`, `b2clogin.com`, `onmicrosoft.com`, `sharepoint.com`, `googleapis.com`).
- **Hard ARTEX gates & single source of truth (`internal/huntqueue`, `internal/store/views.go`, `internal/store/queue_programs.go`)**: `huntqueue.IsArtexReady` now hard-gates on `VerifiedPayout90d == true`, unconditionally rejects `CaptchaOrBotBlock` and `PhoneOrOTPRequired` even when `HeldCredAccounts >= 2`, and unconditionally rejects `StagingOrTestnet`. `store.ProgramDetail.ArtexReady` removes its duplicated hand-written formula, propagates `scope_entries.reward_tier` through `EntryView` into `queueScopeEvidence.RewardTier` for full tiered-reward parity with `HuntQueueTop(Artex: true)`, and evaluates the program's live in-scope targets through the same `huntqueue.IsArtexReady` function (`TestV8ProgramDetailArtexReadyParityWithQueue`).
- **Scoped `authorized_roots` vs `authorized_hosts_and_paths` & two-step preflight contract**: `authorized_roots` contains only non-shared, non-internal, non-third-party `wildcard` suffixes (e.g. `suite.acme.example`), so path-limited URLs and single subdomains are never widened to a whole apex; non-null `authorized_hosts_and_paths` preserves exact host and path scope constraints across `/api/v1/programs` and `/api/v2/programs` (e.g. `api.sub.acme.example`, `app.acme.example/v2`, `*.suite.acme.example`). Callers always run the two-step ARTEX preflight sequence: (1) filter candidates with `artex=true` first (because `authorized_hosts_and_paths` includes static download entries such as `downloads.acme.example/ext/latest.xpi`), then (2) verify concrete host/path scope against `authorized_hosts_and_paths` (using `authorized_roots` strictly for wildcard-suffix coverage) while inspecting scanned status, hunter/asset competition density, and two-account business workflows.
