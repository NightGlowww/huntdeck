# The pipeline: scope in, findings out

How a target travels through HuntDeck, which code owns each hop, and which
test holds the hop shut. Written so a change in one link cannot silently cut
another: every link here has a guard that fails loudly when the link breaks.

```
platforms ──poll──▶ changes ──▶ hunt_queue ──handoff──▶ ScopeSentry
                                      │                     │
                                      ▼                     ▼
                                 notifications ◀──── Summary{tasks, targets, node, programs}
```

## 1. Scope arrives (poll → changes → store)

Polls fetch programs and scope; the diff engine records what changed. Scope
entries land in `scope_entries`; the scanner never reads this table directly —
the handoff does.

## 2. The queue ranks targets (internal/store/queue.go, internal/huntqueue)

`QueueCandidates` joins `target_scores` and — since this week — `scan_handoffs`:
a target the scanner already holds carries the reason "already handed to the
scanner". The score itself is unchanged: scanned is not worthless.

- Guard: `TestQueueMarksHandedOffTargets` — the handed-off target is in the
  queue with the marker.
- The backfill is FIFO (`ScanBacklog`, oldest first): newest-first meant one
  program was scanned ten times while a backlog of hundreds never drained.
- The stall is visible: `StalledFor` renders on /scan and in `doctor`
  (`TestStallFor`); a backlog stuck for two hours says so.

### Ranking and live eligibility (v1.11–v8)

HuntQueue (`huntqueue-v8`) evaluates the full eligible target stream before retaining program
representatives and additional high-priority targets. UI/API counts and rows
recheck current program and scope eligibility, so a previously ranked target
cannot stay actionable after it is ignored, paused or removed. `paying` remains
a program filter; `bounty` separately requires current target-level eligibility;
`ready` filters to Go-ready targets (`huntqueue.IsReady`) without unmet account,
unknown/review-needed access, un-fresh fortress, low-acceptance-yield, internal-network,
third-party store/repo, phone/OTP, CAPTCHA/bot, coupon, paid-plan, regional-shard or
automation/AI blockers; `artex` filters to strictly execution-ready automated targets
(`huntqueue.IsArtexReady`, persisted in `hunt_queue.artex_ready` by migration `0105`). Targets on
programs whose policy forbids authenticated testing carry the `auth_testing_banned`
gate (exempting `source` and `smart_contract`). The stored factor breakdown comes
from the same Inputs and evaluation as the score. On boot, `serve.go` checks
`LatestScoreRun` and triggers an immediate `huntscore-v8` / `huntqueue-v8` refresh
whenever the stored score model revision lags `huntscore.ModelVersion`.

Under the v8 ARTEX preflight contract, callers always select candidates through
`artex=1` first, then validate the chosen target's concrete host and path
against `testability.authorized_hosts_and_paths` (exact single domains such as
`api.sub.acme.example`, path-scoped URLs such as `app.acme.example/v2`, and
wildcards such as `*.suite.acme.example`). `testability.authorized_roots` holds
non-shared wildcard suffixes only (e.g. `suite.acme.example`) and must never be
equated to a single-domain target's apex. Because `authorized_hosts_and_paths`
contains every authorized web/API entry — including static download paths such
as `downloads.acme.example/ext/latest.xpi` — `artex=1` filtering must happen
first, and operator preflight still checks scanned markers, hunter/asset
competition density, and concrete two-account workflows.

Guards include `TestQueueV2ImmediatelyRejectsStaleEligibility`, the queue v2 pagination/coverage and
reward-evidence cases, and the existing handed-off marker tests. Daily ranking
snapshots have model/preset/time provenance, are replaced rather than unioned,
and are excluded from evaluation when legacy, incompatible or immature.

## 3. The handoff (internal/scanhandoff)

`RunWith` is the only door. In order: config → headroom (`CheckHeadroom`) →
healthy node (`chooseNode`, checking `Stalled`, `ContainerMem`, and `MaxQueue`) →
FIFO candidates → the second opinion (`runOpinion`) → per-program project
resolution (`MatchProject` via `list_projects`, creating via `create_project`
only when absent, falling back cleanly if `project:read`/`project:write` is
unavailable) → per-program tasks (`groupByProgram`, `taskName`) →
`CreateTaskDetailed` (binding `bindProject` and out-of-scope `ignore`, enqueuing
immediately in ScopeSentry without a follow-up `StartTask`) → **record**
(`MarkHandedOffWithProject`). Returns a `Summary{Tasks, Targets, ProjectsCreated, Node, Programs}`.

- Both entry points attach the decision model — the page (`internal/web/scanhandoff.go`)
  and the CLI (`cmd/huntdeck/caps.go`). A batch the model blocks is not created;
  `TestASecondOpinionStopsTheBatch` holds block and confirm shut.
- Record-before-start is the load-bearing line: thirteen tasks once sat parked
  while their targets stayed eligible, so the next handoff re-created them.
- Tests that hold each rule: `TestHandoffSendsEachTargetOnce`,
  `TestTasksCarryOneProgramAndSayWhich`, `TestOnlyTargetsFindsAUrlEntryByItsHost`,
  `TestChooseNodeReportsBusyWhenEveryNodeIsFull`.

### Selected handoff and revalidation

`/scan?program=platform/handle&target=...&from=...` is a preview, not execution.
The same selection is available to `scan-handoff --program ... --targets ...`.
Filtering precedes the candidate limit; URL/wildcard aliases resolve within the
selected program. The preview posts its exact displayed scope entries. Its compact return context is integrity-checked separately, bound to the reviewed list and action purpose, so a large submission does not create an oversized redirect or alter execution. Empty,
invalid or no-longer-eligible selections never become the global backlog.

After the optional second opinion and immediately before each task is created,
the shared path rechecks live eligibility. It can only narrow the preview; the
capacity, node, confirmation and record-before-start guards still apply.

- `TestScanSelectionBeforeLimitAndProgramAttribution`
- `TestSelectedHandoffRechecksEligibilityAfterOpinion`
- `TestSelectedHandoffRecordsCreatedTaskWithoutSecondStart`
- Selected-scope CLI tests cover the same host in two programs, empty selectors,
  and a confirm-first opinion that a program selection alone cannot approve.

### Direct handoff from the program page

`POST /programs/{platform}/{handle}/scan` (`internal/web/programscan.go`) is the
Program head's "Scan in ScopeSentry" button: the same selected handoff as
`/scan/now`, started where the hunter already is. It is not a second path:
the handler calls `handOffSelection` → `scanhandoff.RunWith` (headroom, node,
second opinion, project binding, recheck, record-before-start) and then
`notify.ReportHandoff`, so a block, a confirm and a busy scanner behave exactly
as on /scan.

- **Opening the page never calls the scanner.** `programScanView` reads only
  HuntDeck's tables (`ScanConfigRow`, `ScanSelectedCandidates`,
  `ProgramScanHandoffCount`) and mints the return token; the button, the
  "Scanned N" link and the setup link are all drawn from that. The scanner is
  asked only when the form is posted.
- **Only that program's reviewed, exact targets can go.** The form carries the
  targets the page showed, `exact=1`, `program` and a `return_context` bound to
  that list (`readScanPostContext`, purpose `handoff`). The handler refuses
  with 400, before anything is created, a tampered or mismatched token, a
  widened or narrowed list, another program's name, a missing `exact`, and an
  empty target list. A program name alone never becomes "everything the
  program has", and nothing falls back to the global backlog.
- **Shown only when it could work.** Open, listed, not ignored, no pending
  invite, scope visible and in-scope entries; a program whose rules forbid
  automated testing shows a disabled button, and a stale form posted for it is
  refused without calling the scanner. A read-only copy shows nothing and the
  POST is 403.
- **The result comes back to the same page** (same tab and filters) as
  `scan_created` + `scan_targets`, `scan_busy` or `scan_error`, bounded to
  `maxScanResultText` of valid UTF-8. The request drops those parameters
  after reading them (`dropScanFlash`, and `cleanBackURL`), so a message never
  rides along in a tab, a handoff link or the form's `from`.

Guards (`internal/web/program_scan_test.go`): `TestProgramScanHandsOverExactTargetsAndComesBack`
(zero scanner calls on GET, exactly the two in-scope targets plus the
out-of-scope `ignore` on POST, records, flash and "Scanned 2"),
`TestProgramScanRefusesAnythingButTheReviewedSelection` (removing the
exact/targets guard turns it red: two tasks reach the scanner),
`TestProgramScanButtonStates`, `TestProgramScanSecondOpinionAndBusyScannerCreateNothing`,
`TestProgramScanFlashIsBounded`.

## 4. The report (internal/notify/handoff.go)

`ReportHandoff` turns a `Summary` (or the error that stopped the batch) into
`scan_handoff` / `scan_blocked` events and queues them through `route` — the
same path a poll uses, so instant channels fire and digest channels collect.
Best effort: a webhook being down never fails a handoff. The serve loop and
the page call it; the CLI prints to stdout instead.

- Tests: `TestReportHandoffQueuesForMatchingChannels`,
  `TestReportHandoffReportsABlock`, `TestReportHandoffDigest`.

## 5. Where a reader sees it

- /scan — waiting targets, recent handoffs with task ids, the stall warning.
- /queue — the score, the reasons, and the "already handed to the scanner" marker.
- /match — a scope check links to the queue and the scan page.
- /programs/{p}/{h}?tab=scope — links to the queue (platform-filtered) and /scan.
- /programs/{p}/{h} (every tab) — the head's Scan button hands that program's waiting targets over in place, and says "Scanned N" afterwards.
- `huntdeck doctor` — the handoff line: nothing handed over yet / last handoff /
  stuck for N hours.
- Notifications — two event kinds, routed by each channel's rules.

## The last link, now closed

**Scan result → store.** The open link was here: `get_task_progress` (the tool
the handoff first used) returns module timings and no status, so a finished or
failed task was known to the scanner alone. `get_task` does carry it - status,
progress and the end time - which was checked against a real task before the
column landed:

- migration 0078 adds `state`, `status` and `checked_at` to `scan_handoffs`;
- `scanhandoff.Reconcile` reads the newest tasks and keeps the outcome, once
  per task (a finished task is not asked about again),
- it runs with the handoff on the same clock in `serve`, and on demand as
  `huntdeck scan-reconcile [-limit N]`,
- a task the scanner no longer knows is recorded as `gone`; a network or auth
  failure stops the pass rather than marking everything gone.

Guarded by `TestReconcileRecordsWhatTheScannerSays`: the finished task is kept
as done, the forgotten one as gone, and a second pass does not ask about the
finished task again (removing that skip turns it red).

## The failure catalogue (what each link taught)

| Link broke by | Symptom | Guard now |
|---|---|---|
| newest-first batch | one program scanned 10×, backlog starved | FIFO + `TestScanBacklogDrainsOldestFirst` |
| record after start | parked tasks, re-created targets | record before start + `TestASecondOpinionStopsTheBatch` |
| no second opinion on the CLI | blocked batches went out anyway | both runners attach it |
| silent confirm() | every destructive button did nothing | in-page dialog (`askInPage`) |
| reasons truncated to two | the marker never rendered | marker is the first reason |
| looped twice while busy | outbox skipped digest channels | `route` for both paths |
| empty first sync left program un-baselined | first populated scope sync logged every asset as newly added | baseline marker waits for first populated scope + `TestEmptyFirstSyncStillBaselinesFirstPopulatedScope` |
| target rekey treated as delete + add | migrated identifier lost `added_at` and emitted fake `scope_added` | rekey preserves `added_at` without `scope_added` + `TestRekeyPreservesAddedAtWithoutFakeScopeAdded` |
| first web sign-in after public listing | existing private programs and their scope marked new | sign-in after public listing keeps baseline + `TestFirstSignInAfterPublicListingDoesNotMarkExistingPrivatesNew` |
| initial batch contamination in stored scope dates | old baseline assets appeared newly added in `fresh` and queue | migration repair clears contaminated batch dates + `TestMigration0087RepairsInitialBatchContamination` |
| Bugcrowd's sparse accepted count read as a quiet program | a crowded program with few public accepted reports scored as low competition | competition is a soft maximum over submissions, accepted volume, hunters and saturation, with a low-accepted floor + `TestV4CrowdedBugcrowdGiantVsQuietSmallProgram` |
| advertised-ceiling illusion | a large top bounty with no payout history outranked programs that actually pay | observed payouts outweigh the ceiling; no-payout and high-only dampeners + `TestV4AdvertisedCeilingVsActivePayerAndConfidence`, `TestV4ZeroRewardedMatureCeilingAndHighOnlyTiers` |
| queue blind spots (own history, Signal, ID, quota, speed and duplicate cohorts) | targets ranked on a partial view: reports counted twice or not at all, trial-report programs ranked as open, one-signal cohorts | merged personal history, researcher-stats gates and multi-signal cohorts + `TestQueueV4MyReportsMergeAndNoDoubleCount`, `TestQueueV4ResearcherStatsGatingSignalAndID`, `TestQueueV4MultiSignalDuplicatesAndStaleGuard`, `TestQueueV4MultiSourceSpeedCohorts` |
| a new reason or pill with no Chinese entry | a Chinese queue row showed an English sentence | catalog keys for every static and `%s` reason and pill + `TestQueueReasonsAreTranslated`, `TestParameterisedQueueReasonsAreTranslated`, `TestHuntScoreStaticReasonsAreTranslated`, `TestQueueTagsV4Pills`, `TestQueueTagsV5Pills`, `TestQueueTagsV6Pills`, `TestQueueTagsV7Pills` |
| unready or policy-blocked targets ranked at the top of the queue | targets banning authenticated testing, AI agents or automation, or requiring manual coupons/SMS OTP, crowded out testable SaaS/API targets | `internal/testability` Go/No-Go assessment, `auth_testing_banned` gate, `huntqueue-v8` / `huntscore-v8` testability-first weights and `ready`/`artex` filters + `TestV5AuthBannedGateAndSourceException`, `TestV5IsReady`, `TestV5RealisticOrdering`, `TestQueueReadyFiltersBlockersAndNeverFallsBack` |
| unknown/review-needed access bypassed `Ready to test` | `SandboxOrAPIDocs`, `cidr`, or `ip` bypassed `!AccessKnown \|\| NeedsAccessReview`, and `VerdictVerifyFirst` set `Ready = true` | strict `IsReady` access alignment + `Assess.Ready = Verdict == VerdictGo` + `TestV6IsReadyExclusions`, `TestAssessVerifyFirstNeverReady` |
| same-batch wildcard subdomains inflated freshness as new roots | coarse apex matching and unsorted iteration let subdomains under a wildcard claim `NewRoot` credit without per-apex decay | wildcard-first deterministic order, `1/sqrt(n)` per-apex decay on all entries, exact suffix-based wildcard coverage + `TestV6ModelVersionAndFreshApexNewRootWildcardPrecedence` |
| internal/private-network addresses and third-party store/repo listings ranked like testable targets | RFC 1918/non-routable hosts and store/repo URLs got `NewRoot`, `RichBusinessSurface`, and `Ready = true` | `IsInternalOrNonRoutable` / `IsThirdPartyStoreOrRepoHost` / `IsSharedMultiTenantApex` classifiers, readiness/surface penalties, `NewRoot` & `Ready` suppression + `TestIsInternalOrNonRoutable`, `TestIsThirdPartyStoreOrRepoHost`, `TestIsSharedMultiTenantApex`, `TestV6InternalAndThirdPartyPenaltiesAndNewRootSuppression` |
| raw-count `isFortress` and non-USD totals misclassified large/foreign programs | wide-scope or non-USD programs were flagged as fortresses while dense crowded hubs slipped through | scope-density & `USDValue`-aware `isFortress` using `validSaturationCountPtrs` + `TestV7IsFortressScopeDensityAndCurrency` |
| CAPTCHA/bot gates, static/blog URLs, staging-only scope, WS-only endpoints, and 0-valid personal records looked ARTEX-ready | automated runs hit Turnstile/bot walls, low-value marketing paths, WS-only endpoints, or programs with 0 valid reports | `huntqueue.IsArtexReady`, migration `0105` (`artex_ready`), `artex=1` / `"ARTEX ready"` filter, `CaptchaOrBotBlock` rule in `beforeYouTest`, surface/0-valid penalties + `TestV7IsArtexReadyAllGates`, `TestV7ZeroValidDampeningAndOrdering`, `TestV7QueueArtexFilterMaterialisedAndFresh`, `TestBeforeYouTestSurfacesTestability` |
| binary/extension downloads (including `kind="api"`), unverified 90d payouts, `reward_tier` detail-vs-queue drift, held-cred OTP/CAPTCHA bypass, and single-domain rejection from wildcard-only `authorized_roots` | static downloads like `downloads.acme.example/ext/latest.xpi` leaked into ARTEX candidates, `ProgramDetail.ArtexReady` diverged from `HuntQueueTop(Artex: true)`, held credentials bypassed OTP/CAPTCHA gates, or apex equality against `authorized_roots` falsely dropped valid single-domain targets like `api.sub.acme.example` | `IsStaticOrContentURL` handles `kind="api"` on `pathOnly` before API overrides, `huntqueue.IsArtexReady` hard-gates `VerifiedPayout90d` and rejects OTP/CAPTCHA/staging unconditionally, `EntryView` propagates `reward_tier`, `authorized_hosts_and_paths` serves primary exact host/path preflight while `authorized_roots` stays wildcard-only + `TestIsStaticOrContentURL`, `TestV8ProgramDetailArtexReadyParityWithQueue`, `TestV8KindAPIStaticDownloadExcludedFromArtexReady` |
| server kept serving stale model scores after an upgrade | 30-minute ticker only checked `LatestScoreDay`, so a same-day upgrade (e.g. v5 → v6) waited until UTC midnight | `LatestScoreRun` check in `cmd/huntdeck/serve.go` refreshes when stored `model != huntscore.ModelVersion` + `TestLatestScoreRun` |
| GObugfree quick poll overwrote the saved policy | the listing's one-line summary replaced the full policy fetched with the scope detail | the listing leaves `Policy` empty so the store keeps the stored one (`COALESCE(NULLIF(excluded.policy, ''), policy)`) + `internal/platform/gobugfree` tests |
| program-page scan button widened to the program's whole backlog | a form with a program name but no reviewed targets scanned everything the program had, or another program's targets | handler requires this program, `exact=1` and named targets before any call + `TestProgramScanRefusesAnythingButTheReviewedSelection` |
| opening a program page woke the scanner | the head asked ScopeSentry for templates or nodes on every GET | `programScanView` reads only HuntDeck tables + `TestProgramScanHandsOverExactTargetsAndComesBack` (scanner request count is 0 after GETs) |
| scan outcome copied into links | the scope tab's handoff link and the form's `from` carried `scan_created`, so a stale message came back | `dropScanFlash` + `cleanBackURL` + the same test (no `scan_*` anywhere in the follow-up page) |
