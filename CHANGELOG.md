# Changelog

All notable changes to HuntDeck. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/): the API under `/api/v1` and
`/api/v2`, the configuration variables and the database (upgraded in place on
start) stay compatible within a major version.

## [Unreleased]

## [2.21.0] - 2026-12-30

### Added

- **Access records (SEC-896)** let you compare one queue item with an existing HAR file in your browser. You can keep the response status and time in the current tab. The file stays on your device.

### Fixed

- **Policy sidebar (SEC-895)** keeps the bounty table level with the contents list on wide screens. Long asset tables scroll independently and retain their column headings.

## [2.20.2] - 2026-12-30

### Changed

- **Policy contents (SEC-879)** use a wider index with clearer heading levels and a marker for the current section. On smaller screens, a compact chapter menu follows the reader.
- **Queue rows (SEC-878)** keep the target and copy control together. Eligible rows show a quiet **Handoff preview** link next to **Score details**.

### Fixed

- The project tabs no longer cover the policy index or the heading selected from it. Moving between sections on the same page preserves keyboard focus and avoids reloading the document.

## [2.20.1] - 2026-12-30

### Changed

- **Program details (SEC-803)** put the program name, Watch and the platform link first. **More actions** groups secondary controls and keeps them reachable on small screens.
- **Test requirements** show specific restrictions and distinguish self-service signup from platform-provided credentials.

### Fixed

- The Signal notice shows the submission cost once, distinguishes missing scores from scores below the minimum, and gives priority to closed, paused or removed status.
- Handoff history counts transferred targets without claiming that scans have finished.
- Bounty ranges and metric labels wrap on narrow screens and at larger text sizes.

## [2.20.0] - 2026-12-29

### Added

- **Retest records (SEC-730)** can be appended with `huntdeck_report_retest` over HTTP or stdio using the report’s current revision. Read-only clients keep their existing restrictions.
- **Unknown retest times (SEC-730)** can be saved in the form or by sending `last_retested_at: null`. The history shows the record date separately.

### Changed

- **Queue labels (SEC-731)** distinguish stored criteria from verified access. `metadata_ready` mirrors `ready` and `egress_verified` stays null when access is unknown.

### Fixed

- **Report reopenings (SEC-729)** exclude routine replies, assignments and listing timestamps. Find them in **After closure**. Explicit platform transitions and requests for more information remain separate from these hints.
- Current duplicates and spam no longer create automatic retest work. Their timelines and manually recorded reviews remain available.
- The sidebar footer keeps its compact spacing on shorter desktop screens.

## [2.19.2] - 2026-12-29

### Changed

- **Navigation (SEC-728)** groups program invites, assets, scope checks, changes and the project inbox together. Personal reports and standing have their own section. The board, queue and management links stay within reach on shorter screens.
- **Appearance** defaults to Blue White for new browsers. All six palettes retain saved choices. Compact tables and text size can be adjusted independently.
- **Project inbox** separates Cloudflare deployment from connecting an existing HuntMail. On wide screens a message opens beside the list, and closing it returns focus to its subject.

### Fixed

- The public Standing preview now shows a separate example of personal platform statistics. Mobile menus and report filters leave more room for results.

## [2.19.1] - 2026-12-29

### Fixed

- **GObugfree timeline (SEC-605, SEC-623)** retains original public state labels alongside the interpreted transition. When the feed mirrors the original submission as a status update, report detail and evidence show one submission at the precise platform time. The two source records remain in storage.

## [2.19.0] - 2026-12-29

### Added

- **Official feedback (SEC-605)** appears on the personal report list, individual reports, CSV, REST and MCP. Search rejection reasons and filter by local updates, platform activity or reopening history.
- **Retest desk (SEC-606)** records progress, external references, versions, blockers and manual outcomes in HuntDeck. Analytics reports decision intervals, rating differences, categories by program and the proportion of explicit reversal and upheld outcomes.
- **Redacted history (SEC-607)** downloads as JSON or Markdown. The local evidence command reads a single stored report without logging in. Opted-in write-up changes are versioned and the existing clear action removes all versions.
- **Sync data quality (SEC-609)** distinguishes missing payment information, estimated amounts and zero values. Program details retain the last successful check when a scope fetch fails.

### Fixed

- A GObugfree list refresh no longer replaces detailed feedback. Missing historical destinations stay unknown. Reopened reports require a separate subsequent rejection to appear as rejected again.
- **Session continuity (SEC-608)** stores renewable GObugfree grants encrypted in the data directory. Account changes and revocation invalidate them. Report readers receive no platform credentials.

## [2.18.0] - 2026-12-28

### Added

- **Quick navigation (SEC-470)** opens with ⌘ K or Ctrl K. The board now compares open programs by platform and links to each filtered list.
- **Appearance** adds the warm Amber palette and reversible mouse previews. All six palettes support light, dark and system modes. The theme menu and Preferences share the saved choice.
- **Sync & accounts** opens directly from the sidebar. Filter the schedule by problems, disabled platforms or unsaved edits, and review the last twelve runs in the history strip.

### Changed

- Project changes now sit with programs, assets and invitations. Personal reports and analytics stay together, separate from platform disclosures and payouts.
- Page actions move beside their titles. Common filters are available from the folded toolbar. Program metrics stay expanded on Overview and fold on other tabs.
- The new sign-in screen, dashboard, settings and integrations share a color system. Existing routes, saved views and board layouts remain compatible.
- **Workspace reads (SEC-476)** reuse platform timestamps until the database changes. The schedule reads report counts without loading private write-ups, and preference pages skip unrelated platform checks.

### Fixed

- Switching languages retains filters and the current settings tab. The column chooser stays above the mobile dock. The board distinguishes private program totals from pending invitations.

## [2.17.0] - 2026-12-27

### Added

- **Scope review (SEC-466)** checks an existing inventory against one program using `POST /api/v1/scope/validate` or `huntdeck_scope_validate`. Each item includes its rule, last scope check and any recorded withdrawal. New notification channels include scope removal alerts. Saved subscriptions keep their existing settings.
- **Payment evidence (SEC-467)** separates advertised rewards, observed payments and estimates in the program API and MCP. Severity summaries show paid report counts and how many amounts were visible.
- **Personal reports (SEC-468)** now include the number of decisions and duplicate rate by submission month. Months with no decisions return a null rate.

## [2.16.1] - 2026-12-27

### Fixed

- **Hunt queue (SEC-464)** now opens score details below the selected row
  across the full table. The row stays the same height. The breakdown uses
  two columns on wide screens and one on phones.
- The queue now scrolls with the page. Platform, filters and handoff
  status have separate menus, with the view switch beside the page title.
  The Chinese labels distinguish the largest deduction and the handoff
  state, and the manual-only notice appears once.

## [2.16.0] - 2026-12-27

### Added

- **Comment notifications (SEC-462)** can send a count and the latest
  comment time without including comment text. Select **New comment**
  in a channel and optionally **Skip automated comments** to exclude
  recognized bot messages. Both switches start off.
- Report events on webhooks now include `platform_state` when known.
  The optional `report_comment` event also carries the comment count.

### Changed

- **Polling schedule (SEC-461)** shows one summary row per platform.
  **Edit** opens its intervals, sign-in details and options. The save bar
  appears when something changes. **Sync now** offers separate quick
  and full actions without changing the schedule.
- **Reports (SEC-462)** show HackerOne's original state names. The
  **Passed triage** date marks the handoff to the program. Filters,
  Analytics, API groups and the CSV column name `triaged` stay compatible.
- Public read-only installations allow link previews for filtered lists
  and searches. Private installations retain the existing access controls.

### Fixed

- A HackerOne retest is announced as Retesting and its completion as
  Resolved. Digests keep updates from different reports separate.
- The 90-day valid report count for Bugcrowd includes accepted reports
  awaiting resolution. Lists, charts, sorting and CSV use the same dates.

## [2.15.2] - 2026-12-27

### Fixed

- **GObugfree (SEC-460)** selects the enrolled authenticator according to
  the source of the one-time code. Vault logins no longer force the old
  local device. Authenticator names stay in the browser.

## [2.15.1] - 2026-12-27

### Fixed

- **Account sync (SEC-459)** reports the separate website sync switch and
  interval in the private API and MCP. The catalog check verifies the optional
  platform selectors and 27 unique tools.
- Due personal reports and researcher metrics now run before optional bulk
  statistics. The latter has its own deadline within the existing 45-minute
  limit. Completed batches stay saved and unfinished work raises a warning.

## [2.15.0] - 2026-12-27

### Changed

- **Sidebar and page titles (SEC-456)** put the dashboard first and separate
  programs, platform activity, personal work and administration. Disclosed
  reports and bounty payouts have independent entries. The Chinese interface
  uses the same names for destinations, breadcrumbs and keyboard help.
- **Mobile navigation (SEC-456)** keeps page titles visible when you arrive
  through the menu. Narrow sidebars keep the current destination in view.
- **Settings (SEC-458)** groups controls by task. Search for a platform
  or service, edit polling intervals together, or discard pending changes.
  Display, report and scoring preferences retain their direct links.
- **Hunt board (SEC-452)** opens with program totals and the share of open
  programs that pay bounties. The queue now moves, resizes and hides with
  the other panels in **Customize**.
- **Navigation and lists (SEC-452)** use clearer headings and lighter
  dividers. Phone layouts group related values, and each System or
  Integrations card opens with a single tap.

### Fixed

- **Polling intervals (SEC-458)** show errors beside the field and keep the
  other edits in place. Compound values such as `1h30m` no longer show an error.
- **Theme menu (SEC-452)** keeps a selection when you click the mode or
  colour label. Previously the menu could close before applying the choice.
- **Sign-in (SEC-452)** lets you show and hide the access password using
  the eye button. The field starts masked.

## [2.14.5] - 2026-12-27

### Fixed

- **Personal data sync (SEC-459)** detects incomplete report lists and preserves
  historical rows. Intigriti follows short payout pages. Inspectiv keeps previous
  payment data when transaction history is incomplete.
- The private `/api/v1/accounts` endpoint and `huntdeck_accounts` report sign-in
  status, per-mode sync results, report coverage and saved standing. Report
  analytics can filter by platform. 1Password verification can check a single
  platform without reading other bindings.

## [2.14.4] - 2026-12-27

### Fixed

- **Account status (SEC-455)** updates the sidebar, details and counts after
  a sync without replacing drafts. A recent successful sync remains visible
  after a restart while fresh verification is pending. The Accounts page and
  1Password hub now share the same readiness check.

## [2.14.3] - 2026-12-27

### Changed

- **1Password requests and idle sessions (SEC-454)**. Viewing settings
  no longer reads every vault code. Request a single code when needed.
  Automatic logins still use the current code. Idle checks follow cookie
  and token expiry, with a daily fallback for unknown lifetimes.

## [2.14.2] - 2026-12-26

### Fixed

- **Platform sign-in (SEC-453)** activates the Google Authenticator control
  on the Bugcrowd method picker, recognizes the masked HackerOne authenticator
  field next to a security key option and accepts CyberBay phone numbers
  with an explicit country code and space-separated digits.

## [2.14.1] - 2026-12-26

### Added

- **1Password platform logins (SEC-451)** match accounts in one vault and
  verify the selection before applying it. Website sign-ins pick up rotated
  passwords and request current authenticator codes when needed.

### Fixed

- **Bugcrowd sign-in (SEC-451)** now prefers Google Authenticator when
  Okta starts with a passkey or lists multiple methods. Native 1Password
  OTP bindings fetch a fresh code during verification. Existing setup
  keys and Bugcrowd Legacy OTP remain supported.

## [2.14.0] - 2026-12-24

### Added

- **1Password Environments Support (`internal/config`, `internal/onepassword`, `cmd/huntdeck`, SEC-448)**:
  - Implemented `onepassword.EnvironmentClient` (`ListEnvironments`, `ListEnvironmentSecrets`, `UpsertEnvironmentSecret`) on the official pure-Go 1Password SDK (`v0.5.0`) Service Account client with `EnvironmentSecret.Value` excluded from JSON (`json:"-"`) and `ErrWriteDenied` mapping.
  - Added `HUNTDECK_1PASSWORD_ENVIRONMENT` with strict allow-list `config.IsOnePasswordEnvironmentField` (only the 9 platforms and 6 integration groups; never overrides `HUNTDECK_PASSWORD`, `HUNTDECK_READ_ONLY`, `HUNTDECK_ALLOWED_HOSTS`, `HUNTDECK_1PASSWORD_*`, or bootstrap settings) and `Source.Fallback` precedence so explicit local `app_settings` always win.
  - Wired `applyOnePasswordEnvironment` on startup ahead of `resolveOnePasswordConfig` (failures isolated under `opErrors["environment"]`), plus `GET /settings/1password/environments`, `GET /settings/1password/env-preview` (`reveal=false`, metadata-only), and `POST /settings/1password/env-export` (optional `clear_local`).
- **Dedicated `/1password` Hub & Navigation (`internal/web`, `internal/i18n`, SEC-448)**:
  - Added `/1password` to the **Integrations** sidebar (`#i-key`, hidden in read-only mode) and a **1Password** card/metric/warning notice on `/integrations` and `/system`.
  - Built `/1password` aggregating the KPI status strip, startup error banner, 4-step Service Account setup guide (`Set up your service account` → `Vault access` → `Environments access` → `Save service account token`), connection & automation form, Environments preview/export panel, Vault operations (`Verify all bindings`, `Auto-discover & bind`, `Sync held test credentials`), unified secret inventory matrix across platforms/integrations/notifications, and Passkey Chrome extension card.
  - Added complete Chinese translations (`zh.json`, `js/zh.json`) and theme-variable CSS (`35-onepassword.css`).
- **Automatic & Batch Test Credential Sync (`internal/onepassword`, `internal/store`, `internal/testcreds`, `internal/web`, `cmd/huntdeck`, SEC-448)**:
  - Added `HUNTDECK_1PASSWORD_CREDS_VAULT` and `HUNTDECK_1PASSWORD_AUTO_SYNC_CREDS` (read-only blocked).
  - Extracted shared `onepassword.BuildTestCredentialItem` and `DeriveScopeURL`, added `store.HeldTestCredentialPrograms`, added `testcreds.Options.OnCredentialReady` (triggers after `SaveTestCredentials` for newly held or rotated non-revoked sets with panic recovery and redacted logs), and added `POST /settings/1password/sync-creds`.
- **First-Class CLI, REST API, OpenAPI & MCP Tools (`cmd/huntdeck`, `internal/web`, `internal/mcpserver`, SEC-448)**:
  - Added `huntdeck onepassword status|verify|vaults|environments|sync-creds` (strictly read-only DB/config, `reveal=false`, zero secret output) and a `1Password:` summary line in `huntdeck status`.
  - Added optional `onepassword` summary on `GET /api/v1/status`, plus `GET /api/v1/1password/status` and `POST /api/v1/1password/verify` with full EN/ZH OpenAPI specs and read-only hiding (`/1password`, `/api/v1/1password/*`).
  - Added MCP tools `huntdeck_onepassword_status` and `huntdeck_onepassword_verify` (read-only).
- **Documentation (`docs/1password.md`, SEC-448)**:
  - Added dedicated `docs/1password.md` covering Vaults, Environments, Passkey extension, 4-step Service Account wizard, CLI, API, MCP, and security model; updated `README.md`, `AGENTS.md`, `docs/configuration.md`, `docs/cli.md`, `docs/mcp.md`, `docs/api.md`, and `docs/web-ui.md`.

### Fixed

- Kept `countLocalNotifySecrets` on `/1password` aligned with `/api/v1/1password/status` for `bark` and `serverchan` channels, and skipped revoked test credential sets during auto-sync and batch sync.
- Updated `TestMCPPageListsEveryTool` for the 26 registered MCP tools.

## [2.13.1] - 2026-12-23

### Fixed

- **i18n Catalog (`internal/i18n/catalog/zh.json`, SEC-447)**:
  - Added missing Chinese entries for `Test Credentials`, `username`, and `password` flagged by `TestGoBuiltLabelsAreTranslated` on `programcreds_op.go`.

## [2.13.0] - 2026-12-23

### Added

- **Full-Stack 1Password Core (`internal/onepassword`, SEC-447)**:
  - `ItemSummary.Tags`, batched/deduplicated `BatchResolver`/`ResolveAll` (official SDK batch call and memoized Connect server lookup), and `Writer`/`CreateItem`/`UpdateItem`/`UpsertItem` preserving user-added custom fields, Passkeys, and extra websites with deterministic `huntdeck:` sync tags and `ErrWriteDenied` handling.
  - Expanded `GroupKeywords`, `GroupBindableFields`, and `SuggestGroupBindings` across all 9 platforms, 6 integration groups, and 5 notification channel kinds with English/Chinese field labels and single-secret fallback.
- **Integration & CLI `op://` Support (`internal/config`, `cmd/huntdeck`, SEC-447)**:
  - `op://` secret references across `HUNTMAIL_URL`, `HUNTMAIL_API_KEY`, `HUNTDECK_PROXY`, `HUNTDECK_AI_KEY`, `HUNTDECK_POJIA_KEY`, `HUNTDECK_SCAN_KEY`, `HUNTDECK_JEV_KEY`, and `HUNTDECK_JEV_PROXY` with fail-closed semantics on `HUNTDECK_PROXY` and `HUNTDECK_JEV_PROXY`.
  - Wired `runtimeCfg` before `loginBrowser` in `serve` and across `ai-check`, `ai-extract`, `audit-texts`, `triage`, `scan-handoff`, `scan-reconcile`, and `doctor` (which now audits all `app_settings` and `notify_channels` `op://` references read-only).
- **Dynamic Notification Channel `op://` Secrets (`internal/notify`, `internal/web`, SEC-447)**:
  - `Validate` vs `ValidateResolved`, masked `"1Password"` display, dynamic `Notifier.ResolveSecret` resolution right before sending/testing (rotation without restart), `1Password` badges, and `Bind from 1Password` picker on channel forms.
- **Bidirectional Test Credentials, Auto-Discover, Migration, Verify All & Browser Badge (`internal/web`, SEC-447)**:
  - `POST /programs/{platform}/{handle}/credentials/1password` idempotent upsert from a program's Credentials tab (`internal/web/programcreds_op.go`).
  - `POST /settings/1password/verify`, `GET /settings/1password/discover`, `POST /settings/1password/bind-bulk`, and `POST /settings/1password/export-group` (verifies every new `op://` reference before replacing local values), manual per-field mapping in `onepassword.js`, `Bind from 1Password` on `/llm` and `/email/setup` / integration cards, and an `1Password extension` status chip on **Settings › Browser**.
  - Full Chinese translations (`zh.json`, `js/zh.json`), accessible CSS rules, and updated `docs/configuration.md` / `docs/web-ui.md`.

## [2.12.0] - 2026-12-23

### Added

- **1Password Credential Broker (`internal/onepassword`, `internal/config`, `internal/overrides`, SEC-446)**:
  - Official pure-Go Service Account SDK (`service_account`, default) and optional self-hosted Connect Server (`connect`) provider with `op://` reference parsing (`op://<vault>/<item>[/<section>]/<field>[?attribute=otp]`), encrypted-only `op://` storage, and runtime resolution with per-platform failure isolation.
  - `HUNTDECK_1PASSWORD_PROVIDER`, `HUNTDECK_1PASSWORD_TOKEN`, `HUNTDECK_1PASSWORD_URL`, `HUNTDECK_1PASSWORD_VAULT`, `HUNTDECK_1PASSWORD_PROXY`, and `HUNTDECK_CHROME_1PASSWORD_EXT` application settings (documented in `docs/configuration.md`), keeping `HUNTDECK_PASSWORD` self-contained and refusing 1Password integration and browser extensions in read-only mode.
- **Settings › Accounts `1Password` Card, Picker & Diagnostics (SEC-446)**:
  - `1Password` connection card, `Bind from 1Password` metadata-only picker writing `op://` UUID references (never returning secret values), connection test and vault sync routes, and a `huntdeck doctor` 1Password check.
- **Opt-In 1Password Chrome Extension Policy (`Dockerfile`, `Dockerfile.prod`, `internal/browser`, `internal/weblogin`, SEC-446)**:
  - Baked read-only Chrome/Chromium managed policies for the official 1Password extension (`aeblfdkhhhdcdjpifhhbdiojplfjncoa`), kept inactive (`--disable-extensions`) until enabled in **Settings › Application › Login browser** for autofill and Passkey sign-ins.

## [2.11.0] - 2026-12-23

### Added

- **Accessible On-Demand `info-tip` Component (`internal/web/templates/partials/infotip.html`, `internal/web/static/css/03-page.css`, `internal/web/static/app.js`, `internal/web/static/pjax.js`, SEC-444)**:
  - Reusable accessible `info` icon + popover tooltip supporting mouse hover/click, keyboard focus/`Escape`, touch hit-targets, `aria-expanded`/`aria-describedby` wiring, viewport clamping, and PJAX cleanup, plus `TestUIHierarchyAndCopy` (`internal/web/copy_hierarchy_test.go`) verifying EN/ZH accessibility and copy hygiene.

### Changed

- **Full-Site UI Hierarchy, Copy Reduction & Explicit Action Labels (SEC-444)**:
  - Redundant secondary kickers, subtitles, slogans, and helper paragraphs trimmed across hunting views, workbenches, settings, notifications, logs, integrations, email, reports, and program detail pages.
  - Optional context moved into on-demand `info-tip` popovers while keeping required context (currency conversion notices, local storage scope, and destructive `data-confirm` warnings) directly visible.
  - Primary and secondary buttons rewritten to explicit action + object wording (e.g., `Save threshold`, `Save sync settings`, `Clear logs`, `Check scope`, `Save report`, `Send test`, `Save handoff settings`).
  - Vertical spacing above empty-state CTAs restored with `.integration-empty-hero + p` in `internal/web/static/css/33-workbench.css` after dropping redundant empty-state grids.
  - Chinese catalog expanded with 126 new translations in `internal/i18n/catalog/zh.json`.

## [2.10.3] - 2026-12-23

### Changed

- **v8 ARTEX Preflight Contract & Reference Sync (SEC-432)**:
  - Synchronized Methodology templates (EN/ZH), CLI help (`huntdeck queue --artex`), MCP tool schemas (`huntdeck_program`, `huntdeck_queue`), OpenAPI 3.1 descriptions (`openapi.json`, `openapi.zh.json`), and documentation (`docs/mcp.md`, `docs/api.md`, `docs/web-ui.md`, `docs/pipeline.md`, `docs/design/strengthening.md`) to `huntscore-v8` / `huntqueue-v8`.
  - Documented the two-step ARTEX preflight sequence: filter candidates via `artex=true` / `artex=1` first, then verify concrete host/path scope against `testability.authorized_hosts_and_paths` (such as `api.sub.acme.example`, `app.acme.example/v2`, and `*.suite.acme.example`). `testability.authorized_roots` is restricted to wildcard suffixes (such as `suite.acme.example`) and must not be equated to single-domain target apexes; operators still inspect scanned status, competition density, and two-account business workflows.

### Fixed

- **Static Downloads Mislabeled as `kind="api"` (`internal/testability/surface.go`, SEC-432)**:
  - `IsStaticOrContentURL` now handles `kind="api"` alongside `url`, `domain`, `wildcard`, and empty kinds so static installer/extension downloads such as `downloads.acme.example/ext/latest.xpi` are excluded from `artex_ready` while genuine API endpoints remain eligible (`TestIsStaticOrContentURL`, `TestV8KindAPIStaticDownloadExcludedFromArtexReady`).
- **Authorized-Roots Single-Domain Preflight Misuse (SEC-432)**:
  - Clarified across API, MCP, OpenAPI, and pipeline docs that `authorized_hosts_and_paths` (not wildcard-only `authorized_roots`) is the primary host/path scope check after `artex=true` filtering, preventing valid single-domain targets from being falsely rejected and preventing un-filtered static download paths in `authorized_hosts_and_paths` from being selected directly.

## [2.10.2] - 2026-12-23

### Fixed

- **Tiered-Reward `ProgramDetail.ArtexReady` Parity (`internal/store/views.go`, `internal/store/queue_programs.go`, SEC-432)**:
  - `EntryView` now loads `scope_entries.reward_tier` and passes it into `queueScopeEvidence.RewardTier`, restoring `ProgramDetail.ArtexReady` parity with `HuntQueueTop(Artex: true)` on multi-tier reward tables (e.g., Bugcrowd programs with named scope tiers).
  - Aligned `views.go` `fortress` / `VerifiedPayout90d` evaluation behind the 7-day `statsFresh` window, added `d.RemovedAt != nil` to the `programDetailArtexReady` fast exit, moved `readQueueResearcherStats` ahead of `testability.Assess` so `hardReqUnmet` includes researcher standing (`id_verified`, `min_signal`, report quota) identically to `queue_programs.go`, and added a `ps.rewards` fallback in `queue_programs.go` when `programs.rewards` is empty.

## [2.10.1] - 2026-12-23

### Added

- **Exact Scope Host/Path Field (`authorized_hosts_and_paths`, SEC-432)**:
  - `store.ProgramDetail` and `apiTestabilityJSON` (`/api/v1/programs/{platform}/{handle}`, `/api/v2/programs/{platform}/{handle}`) now expose non-null `authorized_hosts_and_paths` preserving exact host and path constraints across live in-scope web/API targets (excluding internal and third-party store/repo entries).

### Changed

- **HuntScore v8 & HuntQueue v8 (`huntscore-v8`, `huntqueue-v8`, SEC-432)**:
  - `huntqueue.IsArtexReady` now enforces `VerifiedPayout90d == true` as a hard gate, unconditionally rejects `CaptchaOrBotBlock` and `PhoneOrOTPRequired` even when `HeldCredAccounts >= 2` (while still allowing 2+ held credentials to bypass manual coupon requests), and unconditionally rejects `StagingOrTestnet`.
  - OpenAPI (`openapi.json`, `openapi.zh.json`), EN/ZH methodology templates, `docs/cli.md`, `docs/mcp.md`, `docs/design/strengthening.md`, and `docs/pipeline.md` aligned to v8.

### Fixed

- **Static Download & Binary Extension False Positives (`internal/testability/surface.go`, SEC-432)**:
  - `reStaticExt` now covers `.xpi`, `.crx`, `.dmg`, `.exe`, `.msi`, `.msix`, `.pkg`, `.deb`, `.rpm`, `.appimage`, `.apk`, `.ipa`, `.aab`, `.jar`, `.war`, `.bin`, `.iso`, `.img`, archives, fonts, and media; `reStaticPath` covers `download`/`downloads`/`dl`/`releases`/`ext`/`installers`/`binaries`/`dist`/`packages`; `reStaticHost` covers `downloads.`/`dl.`/`static.`/`assets.`/`media.`/`files.`/`mirrors.`/`releases.`.
  - Evaluated `reStaticExt` and `reStaticPath` strictly on `pathOnly` (query/fragment safe), checked binary/static extensions before any API override, and narrowed `reActiveAppToken` to `reAPIEndpointToken` so `/download/app/` and `app.example.com/blog/...` are no longer rescued.
- **Detail vs Queue `artex_ready` Discrepancy & Over-Broad `authorized_roots` (`internal/store/views.go`, `internal/store/queue_programs.go`, SEC-432)**:
  - `store.ProgramDetail.ArtexReady` now delegates directly to `huntqueue.IsArtexReady` across the program's live in-scope targets, removing the duplicated hand-written formula, and aligns `VerifiedPayout90d` so positive paid reports inside `[now-90d, now]` count identically in both detail and queue paths.
  - `authorized_roots` now includes only non-shared, non-internal, non-third-party `wildcard` suffixes (preventing path-limited URLs and single subdomains from widening to a whole apex), and `sharedMultiTenantHosts` adds `aws.amazon.com`, `cloudflare.com`, `atlassian.net`, `okta.com`, `auth0.com`, `b2clogin.com`, `onmicrosoft.com`, `sharepoint.com`, and `googleapis.com`.
- **`umask 0077` Test Mode Enforcement (`internal/mcpserver/sessionfile_test.go`, SEC-432)**:
  - `writeSessionFixture` now calls `os.Chmod(file, mode)` explicitly so `TestSessionFileRejectsWrongFilesWithoutEchoOrFallback/public` passes under strict process umasks.

## [2.10.0] - 2026-12-22

### Added

- **ARTEX Execution-Readiness Mode (`0105_hunt_queue_artex_ready.sql`, `huntqueue-v7`, SEC-431)**:
  - `huntqueue.IsArtexReady` and `hunt_queue.artex_ready` column enforcing all 7 ARTEX execution gates (Go-ready 2-account automatable access without OTP/coupon/paid/CAPTCHA/AI-ban/no-automation friction, clean HTTP/Web/API production surface, active paying rewards, healthy competition density, and no `0 valid of N` track record).
  - Consistent `artex` filter and `artex_ready` flag across CLI (`huntdeck queue --artex`), REST API (`/api/v1/queue?artex=1`, `artex_ready`), OpenAPI (`openapi.json`, `openapi.zh.json`), MCP (`huntdeck_queue` `artex` argument), and Web UI (**ARTEX ready** chip), never falling back to unfiltered rows when empty.
  - Program preflight metadata (`artex_ready`, `captcha_or_bot_block`, `staging_only_scope`, `verified_payout_90d`, `zero_valid_history`, and non-nil `authorized_roots`) on `/api/v1/programs/{platform}/{handle}` and `/api/v2/programs/{platform}/{handle}`.
- **Execution-Friction Classifiers & v7 UI Copy (`internal/testability`, `internal/web`, `internal/i18n`, SEC-431)**:
  - `CaptchaOrBotBlock` (Turnstile, reCAPTCHA, hCaptcha, DataDome, PerimeterX, Bot Fight Mode; ignoring scope-exclusion wording), `IsStaticOrContentURL`, `IsStagingOrTestnetTarget`, `IsWebSocketOnly`, and `IsHTTPWebOrAPISurface`.
  - Five v7 compact queue pills (`CAPTCHA / bot`, `Static / blog`, `Staging / testnet`, `WS only`, `Paid in 90d`), `beforeYouTest` CAPTCHA alert rule, 15 Chinese catalog entries in `internal/i18n/catalog/zh.json`, updated EN/ZH methodology pages, and v7 documentation in `docs/design/strengthening.md`, `docs/pipeline.md`, `docs/cli.md`, and `docs/mcp.md`.

### Changed

- **HuntScore v7 & HuntQueue v7 Calibration (`huntscore-v7`, `huntqueue-v7`, SEC-431)**:
  - `0 valid of 1` (`×0.82`) and `0 valid of >=2` (`×0.70`) personal-history dampening with `matchesHunterAuthAPIProfile` boost suppression on `0/N`, static/content, WebSocket-only, and CAPTCHA-blocked targets.
  - Static/content URL discounts (`0.50×` in `huntscore.fresh` with `NewRoot` suppressed, `0.55×` in `targets` and `huntqueue` with `RichBusinessSurface` suppressed), `0.65×` WebSocket-only discount, `0.72×`/`0.75×` conditional staging/testnet discounts, `0.45×` CAPTCHA readiness penalty, and `1.08×` active verified-payout boost (`verified payouts in the last 90 days`).
  - `reRichSurface` no longer treats `staging`, `uat`, and `dev` hosts as business-surface boosts.
  - `huntqueue.IsReady` now allows fresh targets (`<= 14d` or `NewRoot`) on fortress programs while `IsArtexReady` still excludes them.

### Fixed

- **Over-Strict `ready=true` False-Negative Recall Collapse (SEC-431)**:
  - `isFortress` now uses `validSaturationCountPtrs` (excluding raw unaccepted `total_reports`), scope density (`EffectiveInScope`), recent 90-day crowding, and `USDValue` currency conversion across `huntscore.go`, `queue_programs.go`, and `views.go`, so quiet wide-scope SaaS programs and non-USD totals are no longer misclassified as fortresses.
  - Wired structured `programs.test_platform_email` (`PlatformEmailFlag`) into `testability.Assess` and broadened `reSelfSignup` with negation/contact guards while keeping `AuthTestingBanned`, held credentials, coupon, OTP, and paid-plan precedence intact.

## [2.9.0] - 2026-12-22

### Added

- **Internal, Third-Party & Multi-Tenant Surface Classifiers (`internal/testability`, SEC-430)**:
  - `IsInternalOrNonRoutable` (RFC 1918/4193/6598/TEST-NET/loopback/link-local/multicast IPs & CIDRs and `.internal`/`.local`/`.corp`/`.lan`/`.home.arpa` suffixes, skipping `.example*` and `.test`), `IsThirdPartyStoreOrRepoHost`, and `IsSharedMultiTenantApex`.
  - `InternalNetwork` and `ThirdPartySurface` fields across `store.ScoreEntry`, `store.QueueInput`, and `huntqueue.Inputs`, plus v6 compact queue pills (`Private net`, `3rd-party listing`, `~$%s typical`) and full Chinese translations in `internal/i18n/catalog/zh.json`.
  - `## huntscore-v6 and huntqueue-v6` documentation in `docs/design/strengthening.md`, updated `docs/pipeline.md` failure-catalogue guards, and updated EN/ZH methodology pages.

### Changed

- **HuntScore v6 & TargetScore (`huntscore-v6`, SEC-430)**:
  - Severe low-yield swamp tier (`<5%` yield at `>=30` total or `>=100` 90-day reports, or `<10%` at `>=400` 90-day reports, with `Accepted90d` fallback), flooring crowding at `90%` with a `-6` penalty, and widened overall crowding dampener to `Competition < 35` (`0.55–1.00`).
  - USD-converted micro-average payout trap (`avgUSD <= $100` with `topUSD >= 20× avgUSD` -> `0.45×`, `"Micro-average payouts despite high headline cap"`) and a bounty-only low-payout dampener (`Payout < 25` -> `0.75–1.00`).
  - Crowding-aware `TargetScore` (`Competition < 35` dampener in both `programValue` and final score), pause-aware (`0.40×` during temporary bounty pauses), and discounted internal/third-party/wildcard-covered targets without double-penalizing VDPs.
- **HuntQueue v6 & Cohort Shrinkage (`huntqueue-v6`, SEC-430)**:
  - Micro-typical payout skew blend (`(0.15×top + 0.85×typical) × 0.75` when `typical <= $150` and `top >= 40× typical`) with `"typical payout $%s despite $%s ceiling"` transparency reason while preserving `HandedOff` score invariance.
  - Applied Bayesian small-cohort shrinkage (`priorPeers = 4.0`) in `normalizeQueuePrograms` for both speed and duplicate cohorts, and crowding-dampened `queueQuality` (`Competition < 35` -> `0.60–1.00`) requiring `>= 50%` component weight for `ProgramKnown` (continuously shrinking sparser scores toward `40`).
  - Tightened `matchesHunterAuthAPIProfile` to web/API/mobile targets excluding auth-banned, internal, third-party, and paid-plan self-signup assets.
  - Broadened `IsRegionalShard` to detect explicit cloud region DNS labels and infrastructure shard prefixes.

### Fixed

- **`IsReady` & `Assess.Ready` Contradiction (SEC-430)**:
  - `testability.Assess.Ready` now equals `Verdict == VerdictGo` (no longer `true` on `VerdictVerifyFirst`).
  - `huntqueue.IsReady` excludes `Fortress`, `LowAcceptanceYield`, `InternalNetwork`, and `ThirdPartySurface`, and no longer allows `SandboxOrAPIDocs`, `cidr`, or `ip` to bypass `!AccessKnown || NeedsAccessReview`.
- **Same-Batch `NewRoot` Inflation & Coarse Wildcard Matching (SEC-430)**:
  - Replaced coarse apex-only wildcard checks with exact strict-subdomain suffix matching (`readWildcardRules` / `isCoveredByWildcard`) across `scoreentries.go`, `queue_programs.go`, `queue_candidates.go`, and `views.go`, so `*.sub.example.com` only covers strict subdomains of `sub.example.com` and same-batch wildcards suppress redundant `NewRoot` flags.
  - `huntscore.fresh` now sorts wildcards first and applies `1/sqrt(n)` per-apex decay to *all* entries sharing an apex including new roots, with strict precedence `InternalNetwork` > `ThirdPartySurface` > `CoveredByWildcard || RegionalShard` > `NewRoot`.
  - Excluded internal, third-party store/repo, and shared multi-tenant PaaS apexes from `IsRichBusinessSurface` and `qualifiesAsNewRoot`.

## [2.8.4] - 2026-12-22

### Fixed

- **Targets Action Column Overflow & Inline Copy (`/targets`, `targets.html`, `20-lists.css`)**: Moved the copy button from `td.c-open` into `td.c-target` beside each target value (hover/focus-reveal on desktop pointers, visible on touch screens) and removed the shadowed `.tlist th.c-open` / `td.c-open` rules so the rightmost column stays a clean centered `44px` `open-ext` link matching `/changes` and `/disclosed`.

## [2.8.3] - 2026-12-22

### Changed

- **Full-Site UI & UX Polish (SEC-425)**:
  - Unified global keyboard shortcuts in `keys.js` (`.kb-help`), removing the duplicate `.keyhelp` dialog from `app.js` and `02-shell.css`, resolving the `g s` conflict in favor of `/stats`, and adding `g q`, `g r`, `g e`, `g a`, and `g ,`.
  - `.flash.note` info banner styling in `09-forms.css`; polished `/login` (`100dvh`, safe-area padding, focus/error states), global shell scrollbars, focus rings, sticky headers, and mobile tap targets.
  - Inline copy buttons on `/targets`, `/match`, and program Scope tabs; empty/unqueried state with example patterns on `/match`; `role="status" aria-live="polite"` on `/reports` active filter count; sticky desktop sidebars on report details (`.rdetail > .rside`) and notification previews (`.fgrid > .cpreview`); `data-busy` saving feedback on program notes; clear-search link and severity left-accent borders on `/logs`.
  - Tightened `tabular-nums` alignment, mobile tab scrolling, policy prose readability, and Mail split-pane/stepper/metadata responsiveness across `12-board.css`, `15-programs.css`, `18-program.css`, `20-lists.css`, `21-system.css`, `24-browser.css`, `25-accounts.css`, `27-mcp.css`, `28-logs.css`, `30-notes.css`, `32-reports.css`, `33-mail.css`, `34-credentials.css`, and `34-decisions.css`.

### Fixed

- **UI, Heading Hierarchy, Layout & i18n Fixes (SEC-425)**:
  - Missing `.i` base class on the alert icon SVG in `error.html` so 404/500 pages render cleanly.
  - Duplicate `<h1>` headings on `/queue`, `/stats`, `/reports`, `/reports/analytics`, `/standing`, `/email`, `/email/stats`, `/email/setup`, `/email/{id}`, `/reports/{id}`, and read-only tour pages via `.tb-name` / breadcrumb trails in `topbar-title`.
  - Untranslated labels in `match.html` (`.Via.Kind`), `partials/program-email.html` (`.NLSegments`), `partials/mail-message.html` (plurals), `queue.html` (`.qblocked` kind), and `owntour.html` (figcaption), plus `ClearURL` reset links on list empty states when only `q` is set.
  - Settings › Polling grid squeeze at `900–1320px`, missing space in `/queue`'s `Updated` badge, `4px` vertical offset between `/programs` row action icons, and an invalid `<form>` nested inside `<p class="panel-foot">` on `report.html`.

## [2.8.2] - 2026-12-20

### Fixed

- **Plain SemVer Release Versioning (`scripts/version.sh`, SEC-393)**: Derive the next patch version (`vMAJOR.MINOR.PATCH`) on clean builds ahead of a Git tag instead of emitting `-dev.N+SHA` suffixes, keeping diagnostic suffixes only on dirty local working trees.

## [2.8.1] - 2026-12-20

### Added

- **Testability Pre-Flight Engine (`internal/testability`) & `ready` Queue Filter (`0104_hunt_queue_ready.sql`)**:
  - Deterministic Go/No-Go policy assessment (`AccountAccess`, `TwoAccountReady`, `Verdict`, `Ready`), `EffectiveInScope` surface deduplication, regional-shard/rich-business-surface classifiers, and hunter auth/API profile classification.
  - `ready` filter across the CLI (`huntdeck queue --ready`), REST API (`/api/v1/queue?ready=1` and `ready` row field), MCP (`huntdeck_queue` `ready` argument), and Web UI (**Ready to test** chip), filtering out blocked, friction-heavy, and regional-shard targets without ever falling back to unfiltered rows when empty.
  - `testability` (including `effective_in_scope` and `new_roots_90d`) on `/api/v1/programs/{platform}/{handle}` and `/api/v2/programs/{platform}/{handle}`.
- **Settings 2FA OTP Widget, QR/URL Parser, Encrypted Account Notes & Browser Clipboard**:
  - Live 6-digit OTP widget, `otpauth://` QR/URL parser, encrypted account backup notes, and bidirectional login-browser clipboard sync in Settings › Accounts and Browser.
- **USD Earnings & Award-Day FX Conversion (`internal/fx`, `HUNTDECK_EXCHANGE_RATES`)**:
  - Convert report payments in non-USD currencies to US dollars using the European Central Bank's daily reference rates (`amount_usd` in `/api/v1/reports` and `/api/v1/reports/{id}`), showing original amounts beside USD on report pages and Analytics (disable with `HUNTDECK_EXCHANGE_RATES=false` or in Settings).
- **Manual Payments on Synced Reports (`by_hand`)**:
  - Allow adding off-platform or make-it-right payments from a synced report's **Edit** form; syncs keep them and the API flags them with `by_hand`.
- **HackenProof Manual Reports**:
  - **HackenProof** in the **Add a report** platform list.
- **Duplicates & Their Originals (`/reports`, `/reports/analytics`, `/api/v1/reports`)**:
  - Show original-report details on duplicate report pages and in the reports API (`duplicate_of`, `duplicate_of_url`, `duplicate_of_report_id`, `original_severity`, `original_severity_source`, `original_cvss`, `original_submitted_at`, `days_behind`, `original_state`, `original_bounty`, `original_bounty_currency`, `original_title`, `original_vrt`, `original_target`, `original_versus`), using HackerOne GraphQL `"Duplicate of"` lookups, Bugcrowd activity-feed and VRT defaults, Intigriti duplicate IDs, and full details from your own original reports; existing duplicates re-sync once over subsequent polls.
  - **Duplicate** status filter in Reports (`status=duplicate`) and **Duplicates and their originals** breakdown panel in Analytics (`duplicate_originals`).
- **Bugcrowd Submitted VRT Tracking (`submitted_vrt`, `vrt`, `vrt_change`)**:
  - Recover the submitted VRT entry from Bugcrowd report revisions when triage changed it, exposing `submitted_vrt`, `vrt`, `submitted_vrt_severity`, `vrt_severity`, and `vrt_change` on report pages and in the API.
- **Reports On-Demand Sync & Analytics Per-Report Tile**:
  - **Update all** on Reports (`POST /reports/update`, `POST /api/v1/poll/{platform}?mode=reports`) to check the platforms of the reports in view immediately.
  - **Per report** tile on Analytics (`earned_per_report` and `earned_per_non_duplicate`) and reordered total tiles for tablet and phone layouts.
- **Optional Cloudflare Turnstile Pre-Clearance (`HUNTDECK_TURNSTILE_SITEKEY`)**:
  - Support optional Turnstile pre-clearance (off unless configured) when an instance's API sits behind Turnstile.
- **CyberBay Platform Support (`platform/cyberbay`, `CB_*`, `cb`)**:
  - Full CyberBay platform integration across programs, scope, invites (`participate`), terms/rules acceptance, researcher standing, program stats, and own reports/payout transactions, with direct/TOTP/browser login (`community.cyberbay.tech`) or `CB_TOKEN` (`accessToken` / `Cookie`), `cb` CLI/URL alias, Settings › Accounts, OpenAPI, MCP tools, and Chinese i18n.

### Changed

- **Program-Diverse Curated Queue Default (SEC-391)**:
  - Defaulted HuntQueue to curated shortlist mode (`one=1`, one top target per program) while keeping the full target stream accessible (`one=0`), with the Today's Hunt List hero, shortlist counters, timestamps, and top-recommendation highlight.
- **HuntScore & HuntQueue v5 (`huntscore-v5`, `huntqueue-v5`)**:
  - Rebalanced HuntQueue weights to prioritize testability (`Readiness 22%`, `Duplicates 20%`, `Quality 18%`, `Money 14%`, `Freshness 11%`, `Surface 9%`, `Speed 6%`), added the `auth_testing_banned` gate (exempting `source` and `smart_contract`), added `huntqueue.IsReady`, discounted regional shards and wildcard-covered duplicates, boosted rich business surfaces and new roots, and added hunter archetype fit.
  - Hardened HuntScore against stale inflated `StatsTopBounty` ceilings (`topMetric`), repetitive regional shard surface inflation (`EffectiveInScope`), low-acceptance-yield traps, mature public fortresses, paused/`<= $100` USD caps, and `$100k/$250` headline skew; shifted payout weights to `top 0.15 / paid90 0.45 / avg 0.40`; updated `queueReward` to prefer observed `AvgBounty` in USD when `maxCap >= 3`.
  - `huntdeck serve` now checks `LatestScoreRun` and immediately refreshes both HuntScore and HuntQueue when the stored model revision lags `huntscore.ModelVersion`.
- **Analytics Severity Agreement (`severity_agreement`)**:
  - Count `informative` closures as lowered to None (`downgraded`) regardless of their displayed severity.
  - Group `not_applicable`, `out_of_scope`, and `spam` closures separately as **Not comparable (NA/OOS)** (`severity_agreement.not_rated`, empty `severity_agreement` per report) so shares total 100% across all decided reports, and show conditional "changed, from what not known" and "unrated" rows only when present.
  - Count Bugcrowd reports whose priority triage changed as kept, raised, or lowered using the submitted VRT entry's default priority when the VRT entry is unchanged.
- **OpenAPI Schema (`/api/v1/openapi.json`)**:
  - Described the new report and analytics fields, value enums, `status=duplicate`, and `mode=reports`.
- **Top Bar Responsive Layout (`02-shell.css`)**:
  - Narrow the search box first and drop button labels earlier so action buttons do not slide under the search bar on narrower windows.

### Fixed

- **Untriaged Claimed Severity Display (SEC-387)**:
  - Render claimed severity cleanly on untriaged reports instead of mislabeling it as struck-through or unrated.
- **Platform Login, Scope Noise & Latency (SEC-385)**:
  - Suppressed blocking WebAuthn prompts during automated logins, added Okta `"Can't verify"` fallback handling, reduced canceled-request `499` noise, and improved `/paid` and `/healthz` latency.
- **Plain-HTTP LAN/Tailnet Form Saves & Copy Buttons (`Referrer-Policy: same-origin`)**:
  - Switched `Referrer-Policy` from `no-referrer` to `same-origin` so browsers send `Origin` on same-origin POSTs over plain HTTP (fixing CSRF `"Sec-Fetch-Site is missing, and Origin does not match Host"` failures while still withholding referrers from external sites).
  - Clipboard fallback for copy buttons over plain HTTP outside localhost, reporting `"Couldn't copy"` if the browser refuses it too.
- **Website Login & Bugcrowd Okta Passkey Handling (`browser`, `weblogin`, `bugcrowd`)**:
  - Keep pre-filled matching email inputs and clear mismatched ones instead of failing with `"the field doesn't hold what was typed"`.
  - Automatically select `"Verify with something else"` and authenticator TOTP when Bugcrowd's Okta login prompts for a passkey first, instead of timing out.
- **GObugfree Report Sync, Scope Extraction & Rules Parsing (`platform/gobugfree`, `store`, `web`)**:
  - GObugfree report detail sync (timeline, comments, milestones, and opt-in write-ups via `/reports/{id}` with SSR HTML fallback), structured scope target extraction, rules of engagement classification, and synced-empty report UI handling.

### Security

- **Go & `x/net` Updates (`go.mod`, `Dockerfile`)**:
  - Toolchain and dependency updates to Go `1.27.5` and `golang.org/x/net` `v0.64.0`.

## [2.8.0] - 2026-12-09

### Added

- **ScopeSentry Project Affiliation (`scopesentry`, `scanhandoff`, `store`, `0094_scan_handoff_project.sql`)**:
  - Added `Projects`, `CreateProject`, `AssignTasksProject`, `IsPermissionError`, and extended `CreateTaskDetailed` with `bindProject` and out-of-scope `ignore` support.
  - Added automatic per-program ScopeSentry project matching (`MatchProject`) and on-demand creation (with `tag: <platform>`, full program in-scope targets, out-of-scope ignores, template, and node) when missing, falling back gracefully when an `ssk_` key lacks `project:read`/`project:write`.
  - Persisted `project_id` and `project_name` on `scan_handoffs` (`MarkHandedOffWithProject`) and rendered matched/bound ScopeSentry project badges plus an optional manual target-project override selector on `/scan`.
- **Waiting Queue & Scanner Queue Clearing Controls (`/scan`, `store`)**:
  - Added target selection checkboxes, `POST /scan/dismiss` (mark waiting targets as `skipped` without inflating handed-off counts or affecting HuntQueue), `POST /scan/clear-queue` (bulk skip current waiting backlog), and `POST /scan/restore-skipped` (bring skipped targets back).
  - Added `POST /scan/start` (resume paused tasks on ScopeSentry) and `POST /scan/clear-queued` (`QueuedTaskIDs` bulk stop of queued tasks on ScopeSentry).

### Changed

- **Scan Page Metadata Resilience (`web`)**: Added short-TTL server-side caching (`scanMetaCache`) for ScopeSentry templates, nodes, projects, and host memory headroom plus fallback preservation of saved template/node selections so `429` rate limits do not blank `/scan` dropdowns during rapid navigation.

## [2.7.3] - 2026-12-09

### Fixed

- **Scan Reconcile Priority (`store`, `scanhandoff`)**: Prioritize unread,
  `queued`, and `running` tasks ahead of `paused` tasks in `HandoffTasks`, sort
  active tasks by oldest `checked_at` first so stale `queued` tasks rotate
  instead of starving behind newer `paused` entries, and skip `gone` tasks in
  `Reconcile`.
- **Intigriti Structured Report Decoding (`platform/intigriti`)**: Decode
  `report`, `description`, `pocDescription`, `poc`, and `impact` fields in
  `submissionDetailJSON` via `json.RawMessage` and `decodeReportText` so
  structured array or object report bodies unmarshal cleanly alongside strings.
- **GObugfree Rules Acceptance Form (`platform/gobugfree`)**: Parse alternate
  CSRF form input names and document `<meta name="csrf-token"|"csrf_token">`
  tags, submit HTML rules acceptance forms even when no CSRF token input is
  present (sending `Origin`, `Referer`, and collected hidden inputs), and retain
  any fallback JSON error reason when reporting HTML acceptance failures.

## [2.7.2] - 2026-12-09

### Added

- **ScopeSentry Aligned Scan Workbench (`/scan`, `scopesentry`, `scanhandoff`, `store`)**:
  - Added live scanner node health cards displaying online/offline status, version, queue depth against configured `MaxQueue` cap, active running tasks, container memory warnings, and stalled-node indicators.
  - Added clickable task state filter pills (`All`, `Running`, `Queued`, `Paused`, `Failed`, `Finished`, `Gone`, `Not read yet`) backed by `RecentHandoffsFiltered` and `HandoffTasksByID` across full handoff history, plus one-click task ID copy buttons and host chips.
  - Added `StopTask` (`stop_task` MCP tool) and `POST /scan/stop` to pause queued/running/unread tasks on ScopeSentry directly from HuntDeck, and allowed `POST /scan/retry` to re-queue `paused` tasks alongside `failed` and `gone` ones.
- **Opt-In Report Write-Up Sync (`Settings › Reports`, `/reports/{id}`)**:
  - Added per-platform reply/comment syncing and opt-in report write-up syncing (`description`, `PoC`, `impact`) across supported platforms while preserving internal-note exclusion.
- **Native-Style Mobile Bottom Dock (`layout.html`, `10-responsive.css`, `app.js`, `pjax.js`)**:
  - Added a frosted fixed 5-item mobile navigation dock (`/`, `/queue`, `/programs`, `/reports`, `Menu`) with active pill state, non-dock active dot, drawer sync, and PJAX navigation tracking.

### Changed

- **Desktop & Mobile UI/UX Overhaul**:
  - Elevated surface depth, hairline dark-mode borders, shadows, typography rhythm, tabular numerals, horizontally scrollable mobile tabs/filter strips, stacked 2-column `/reports/analytics` mobile breakdown cards, and `>=44px` touch targets with zero overflow down to `320px`.
- **Auto-Accept Rules Enabled by Default (`store/requirements.go`, `cmd/huntdeck/poller.go`)**:
  - Changed `AutoAcceptTermsEnabled` to default to `true` (explicit toggle off still disables and persists), and shortened initial startup delay from `2m` to `30s`.
- **Formal Tag-Driven Release Pipeline (`.github/workflows/ci.yml`, `Makefile`)**:
  - Triggered CI/CD on `v*` release tags using the exact tag version (`v2.7.2`) instead of `-dev.<N>`, serialized production deploys under `concurrency: cicd-prod`, and added `make release-tag VERSION=vX.Y.Z`.

### Fixed

- **GObugfree Rules Acceptance Hardening (`gobugfree/rules.go`, `gobugfree/html.go`)**:
  - Handled `302/303` redirects, `200 text/html` responses, `404` HTML fallbacks, and extra hidden form fields cleanly when accepting engagement rules.
- **ScopeSentry v2.0.411 Integration Alignment**:
  - Preserved `stoppedByUser` pause states on non-terminal tasks, mapped missing-task errors cleanly, and omitted default `scanProfile` so `create_scan_task` inherits templates cleanly.
- **Program Routing & Banner Polish**:
  - Opening `/programs/<platform>`, with or without a trailing slash, redirects to the Programs list filtered to that platform.
  - HuntDeck Public has a shorter banner with a single self-hosting link, with feedback and X links in the sidebar.

## [2.7.0] - 2026-12-07

### Added

- **Per-Platform Auto-Accept Rules Toggle (`Settings › Polling`, `cmd/huntdeck/poller.go`, `store/requirements.go`)**:
  - Added a per-platform `Auto-accept rules` (`自动接受测试规则`) toggle in Settings › Polling (default off, live without restart) that wakes the background auto-accept loop immediately when enabled and accepts pending accessible programs' rules of engagement on platforms implementing `platform.TermsAccepter`.
- **GObugfree Rules of Engagement Tracking & One-Click Acceptance (`gobugfree/rules.go`, `web/acceptterms.go`)**:
  - Tracked per-program `terms_accepted` state (`migration 0090`, omitted from public seeds) across JSON (`rulesAccepted`) and SSR HTML detection.
  - Added `POST /programs/{platform}/{handle}/accept-terms` and `POST /api/v1/programs/{platform}/{handle}/accept-terms`, surfacing a `Rules accepted` badge or an `Accept rules of engagement` action button in the program readiness bar, plus automatic program scope/requirements refresh on confirmation.
- **Cross-Platform Target Tier Rewards (`migration 0088`, `bugcrowd`, `intigriti`, `yeswehack`, `store/queue_rewards.go`)**:
  - Persisted per-entry `reward_tier` (registered in `seedspec.go`) without generating fake `scope_updated` diffs, wired into `queueReward` alongside Intigriti legacy `max_severity` tier names (`Tier 1`–`Tier 3`) and uniform single-row tables.
- **Concrete Requirement Signals & Attack-Surface Prioritization (`huntqueue-v3`)**:
  - Propagated `req_id_verified`, `req_application`, `req_eea`, `req_cleared`, and `req_min_signal` into `QueueInput` and `huntqueue.Score` reasons, added the `surface` factor (`wildcard > cidr > android/ios > domain > ip > url`) and `KindPriority` SQL/Go tie-breaking.

### Changed

- **HuntScore (`huntscore-v3`) & HuntQueue (`huntqueue-v3`) Calibration (`internal/huntscore`, `internal/huntqueue`)**:
  - Kept short tracking histories honest (`Fresh = 0, Known: false` with tracked-day reason instead of indexing inflation), added 31–90d freshness summaries, gated the young-program competition bonus on crowded programs, gated synced-empty scopes (`scope_unavailable`), and prevented locked/inaccessible private teasers (`ScopeUnavailable && InScope == 0`) from receiving invite freshness or private competition bonuses.
- **Dashboard & HuntQueue UI/UX Overhaul (`/`, `/queue`, `queuepage.go`, `zh.json`)**:
  - Replaced long repeated boilerplate sentences on queue rows with color-coded structured signal pills (`.qtags`, `.qkind`), platform labels, and explicit requirement tags while preserving incomplete-disclosure honesty at the page level and in per-row breakdowns.
  - Redesigned `/queue` top `Ranking overview` (`<details class="ranking-evidence">`) into a readable summary bar with structured `Shortlist coverage` and `Outcome validation` cards in both English and Chinese.

### Fixed

- **Initial Scope Baselines & Historical Rekey Repair (`syncer/scope.go`, `syncer/programs.go`, `migrations 0087, 0089`)**:
  - Preserved silent baselines after empty first polls or unauthenticated-to-authenticated transitions, generalized rekey twin matching across key shapes, fixed first-login private baseline detection, and repaired contaminated initial/OOS-first/rekey scope timestamps without removing private visibility history.
- **GObugfree Scope Classification (`gobugfree/scope.go`)**:
  - Forced `"Not in Scope"` / `"Out of Scope"` headings out of in-scope targets and classified non-host web labels (such as `Abacus-ERP`) as `other` instead of `domain`.

## [2.6.5] - 2026-12-05

### Fixed

- **GObugfree SSR `/reports` HTML Budget Parsing & Tier Normalization (`gobugfree/researcher_stats.go`)**:
  - Parsed `Pending-report budget` (`X of Y slots used` / `unlimited`) directly from GObugfree's SSR HTML `GET /reports` response before falling back to recursive JSON scanning across `/reports` and `/engagements/{org}/{slug}/submit`.
  - Normalized lowercase tier labels (`"new"` -> `"New"`) returned by `/researchers/{handle}`.

## [2.6.4] - 2026-12-05

### Added

- **GObugfree Pending-Report Budget & Tier (`gobugfree/researcher_stats.go`, `reportsstanding.go`)**:
  - Added `SetCapHandles` and best-effort inspection of `/reports?size=1&page=1` and `/engagements/{org}/{slug}/submit` to populate `OpenLimit`, `RemainingReports`, `AtCap`, and optional `AcceptanceRate`, while saving `tier` (`New`, `Bronze`, ...) from `/researchers/{handle}`.
  - Rendered open/pending submission budgets as a unified `.st-gauge` (`Pending budget` / `待处理配额`) in the `Quota & rate` column and `Tier` (`等级`) in `Reputation & points` when no separate season score exists.

## [2.6.3] - 2026-12-05

### Fixed

- **HackerOne Identity Verification & Public Profile Fallback (`hackerone/researcher_stats.go`)**:
  - Updated `ResearcherVerification` GraphQL query to read `me.user_identity { identity_verified cleared }` alongside `verified` and `cleared` (replacing nonexistent top-level `me.identity_verified`).
  - Added `SetKnownUsername` and an unauthenticated public `user(username: ...)` GraphQL fallback in `syncer` and `/standing/refresh` so HackerOne Signal/Impact/Reputation and verification status stay fresh even when the website login session needs renewal.

## [2.6.2] - 2026-12-05

### Changed & Fixed

- **GObugfree Verification & Reputation (`gobugfree/researcher_stats.go`)**:
  - Enriched `FetchResearcherStats` with `/researchers/{handle}` (`reputation`, `verificationLevel`, `country`) and `/verification` fallback (`verificationLevel`, `verified`, `latestAttempt.status`), so verified GObugfree accounts display `Verified` and reputation score.
- **YesWeHack Flexible KYC Decoding (`yeswehack/researcher_stats.go`)**:
  - Decoded `kyc` / `kyc_status` cleanly whether returned as a boolean, string (`V`, `validated`, `verified`), or object, plus `kyc_level` (`REGULAR`), `identity_verified`, and `wallet.kyc*`, ensuring verified KYC takes precedence over generic `verified: false`.
- **Clearer `Quota & rate` (`配额与有效率`) Column & 1280px Desktop Fit (`reportsstanding.go`, `reportsstanding.html`, `32-reports.css`)**:
  - Replaced duplicate KPI + separate progress-bar layers with unified `.st-gauge` blocks pairing header metrics (`Weekly remaining 4 / 6` + `Used 2`; `Acceptance rate 18%` + `Threshold 50%`), directionally matching progress meters, and contextual evaluation/recovery footers right underneath.
  - Tightened table column spacing so all 6 columns and window tabs fit cleanly inside 1280px desktop without horizontal scrolling.

## [2.6.1] - 2026-12-05

### Changed & Fixed

- **Standalone Workspace Entry `Standing` / `个人中心` (`/standing`)**:
  - Split researcher standing out of `Reports` (`/reports` & `/reports/analytics`) into its own top-level Workspace sidebar item pointing to `/standing`, with `GET /reports/standing` redirecting cleanly (`302`) to `/standing` and `readOnlyHidden` enforcing the read-only guard on `/standing/*`.
  - Updated Chinese workspace copy from `个人指标` / `已同步指标` to `个人中心` / `已同步平台`, with `Reputation & points` (`声望与积分`) in the table header.
- **Unified Pure-Table Overview on `/standing` (`reportsstanding.go`, `reportsstanding.html`, `32-reports.css`)**:
  - Replaced multi-tier stacked cards and the separate bottom strip with a 4-column top summary bar (`Standing synced`, `Verified accounts`, `Tracked reports`, `Last synced`) above one full-width aligned platform table (`.st-table`) with shared HackerOne window tabs (`90d` / `1y` / `All time`).
- **Faster CI & PJAX Cache Reload Guard**:
  - Updated `.github/workflows/ci.yml` to run race tests on changed Go packages and fixed PJAX cross-deploy head asset version mismatch handling (`pjax.js`, `layout.html`).

## [2.6.0] - 2026-12-05

### Added & Fixed

- **Uniform `/reports/standing` 2-column card grid (`reportsstanding.go`, `reportsstanding.html`, `32-reports.css`)**:
  - Replaced mixed 2-column + 3-column card rows with a single uniform 2-column `.st-grid` (matching the 4-column summary's 50% centerline), pairing meter cards (`Bugcrowd`, `VulBox`) first followed by equal-width score cards (`HackerOne`, `Intigriti`, `YesWeHack`, `IssueHunt`) and keeping session-only/unsynced platforms in the bottom `Other connected platforms` strip.
  - Standardized card header height (`min-height: 60px`), balanced KPI stretching, suppressed already-elapsed Bugcrowd reassessment/slot timestamps (`!t.After(now)`), and rendered HackerOne verification badges inline in the card header.
- **Identity / KYC Verification across platforms**:
  - **YesWeHack** (`yeswehack/researcher_stats.go`): Recognized official `"V"` `kyc_status` enum (alongside `"verified"`, `"validated"`, `"approved"`, and optional `kyc.status`) so verified accounts show `Verified` instead of `Unverified`.
  - **Bugcrowd** (`bugcrowd/researcher_stats.go`): Added best-effort `/profile-service/v1/profile/identityVerification` lookup (`SUCCEEDED` / `APPROVED_VERIFIED`) alongside profile username, country, `All-time points`, and `Rank` (`/profile-service/v1/profile` & `/profiles/{username}/performanceStatistics`).
  - **VulBox** (`vulbox/researcher_stats.go`): Derived real-name verification state from `compare_for_real_status` (`2`) / `real_name` in `/web/account/basic-info`.
  - **HackerOne** (`hackerone/researcher_stats.go`): Added best-effort GraphQL lookup for `identity_verified` and `cleared` on `me`.
- **IssueHunt Points & Report Count (`issuehunt/researcher_stats.go`)**: Enriched `FetchResearcherStats` with `/users/{uniqueName}` `points` and `submittedCount` so IssueHunt renders in the main card grid.

## [2.5.1] - 2026-12-05

### Fixed

- **PJAX cross-deploy stale asset guard (`pjax.js`, `layout.html`)**: Compare stylesheet, head script, page script, and `.sidebar .version` asset URLs during soft navigation and fall back to a full browser reload when a new release changes asset hashes; added `data-no-pjax` to the top-bar reload hint link so clicking `New data: reload` refreshes assets cleanly.
- **Bugcrowd `submissionThrottleCaps` strict parsing & multi-handle fallback (`bugcrowd/caps.go`, `bugcrowd/researcher_stats.go`, `bugcrowd/listing.go`, `store/programlist.go`, `syncer/researcher_stats.go`, `cmd/huntdeck/serve.go`)**: Require `submissionThrottleCaps` to be a non-empty JSON object directly following `"submissionThrottleCaps":` (instead of scanning past `null` into the next unrelated JSON object) and fall back across up to 5 open public bounty engagements before failing so transient/VDP pages never overwrite valid stored stats with zeros.
- **Standing UI defensive guards (`internal/web/reportsstanding.go`)**: Suppress corrupted all-zero Bugcrowd cap metrics, require `WeeklyCap > 0` before displaying `Weekly remaining` or `Full allowance`, and omit the HackerOne `Trial reports left` bar when `RemainingReports` is unavailable.

## [2.5.0] - 2026-12-05

### Added & Polished

- **Reports › Standing UI/UX Redesign (`/reports/standing`, `32-reports.css`)**:
  - Replaced the flat 2-column nested-box grid with a clean 3-tier hierarchy: Quota & Progress cards (`Bugcrowd`, `VulBox` with borderless hairline KPIs and compact side-by-side `<meter>` gauges), 3-column Standing Score cards (`HackerOne`, `Intigriti`, `YesWeHack`), and a compact `Other connected platforms` list (`IssueHunt`, `GObugfree`, `Inspectiv`, and unsynced platforms).
  - Normalized card headings to natural brand casing (`HackerOne`, `Bugcrowd`, `Intigriti`, `YesWeHack`, `VulBox`), consolidated Intigriti verification badges into a single chip with tooltip details, put HackerOne's `90d / 1y / All` (`90天 / 1年 / 全部`) segmented tabs directly in the card header, eliminated duplicate VulBox `Level` / `SeasonTier` cells, and localized future countdowns cleanly (`%d 分钟后`, `%d 小时后`, `%d 天后`).
  - Masked raw UUID handles on IssueHunt in both the platform fetcher (`issuehunt/researcher_stats.go`) and UI layer (`reportsstanding.go`) when a human display name is available.
- **Submission Quota & Recovery Tracking (`hackerone`, `bugcrowd`)**:
  - Added best-effort HackerOne GraphQL `ResearcherSubmissionQuota` (`remaining_reports`, `exhaustion_reason`, `subject_to_signal_requirement`) alongside `trial_report_reset_process` (`Store.SignalRequirementHandle`), displaying remaining trial reports and reset policy directly on the HackerOne card.
  - Parsed Bugcrowd `weeklyNextSlotAt` and `openLimit` (`bugcrowd/caps.go`), always displaying `Next reassessment` (`earliestLiftAt`) when present plus exact `Next quota slot` or rolling 7-day local-report recovery estimate (`Estimated next slot`) when slots are used.
- **HuntMail Setup UI/UX Polish (`/email/setup`, `mailsetup.html`, `33-mail.css`)**:
  - Equalized the two-column setup card heights with integrated disclaimer footer styling, normalized `#msetup-form` field labels, unified checkbox cards to full 100% width, matched card header iconography/badges, and redesigned the bottom explanation & Cloudflare API token permissions section into a balanced 2-column layout.

## [2.4.0] - 2026-12-04

### Added & Changed

- **Reports › Standing (`/reports/standing`, `个人指标`)**:
  - Added a dedicated third sub-tab (`Standing` / `个人指标`) alongside `Reports` and `Analytics` across `/reports`, `/reports/analytics`, and `/reports/standing`, keeping `Reports` navigation highlighted in the sidebar.
  - Added `POST /reports/standing/refresh` for on-demand concurrent refreshing of stored personal researcher standing across all configured platforms, plus responsive cards (`32-reports.css`), semantic `<meter>` gauges for allowances/acceptance/level EXP, verification & tier badges, per-platform local report rollups, read-only tour/guard isolation, and full Chinese localization (`zh.json`).
  - Removed the cramped compact HackerOne stats card from `/reports` and `/reports/analytics` headers so summary metrics span cleanly while keeping the compact H1 card on `/stats/hackerone`.
- **Multi-Platform Researcher Standing (`platform.ResearcherStats`, `store.AllResearcherStats`)**:
  - Extended `platform.ResearcherStats` with profile links, points/rank/impact, acceptance rates & evaluation thresholds, Bugcrowd weekly submission allowance & cap state, KYC/sanction/profile verification flags, season score/tier, level EXP progress, and followed/assigned program counts.
  - Implemented `platform.ResearcherStatsFetcher` across Bugcrowd, Intigriti, YesWeHack, VulBox, IssueHunt, GObugfree, and Inspectiv alongside HackerOne (`ProfileURL`).

## [2.3.3] - 2026-12-04

### Fixed & Polished

- **Reports Table Alignment & Title Ellipsis (`/reports`, `32-reports.css`)**:
  - Centered `.c-sev`, `.c-state`, `.c-bounty`, `.c-submitted`, `.c-triaged`, and `.c-closed` headers and cells under uniform, tighter column widths so status/severity/payout/date columns read with balanced spacing instead of wide visual gaps.
  - Truncated `.rlist .rtitle` cleanly with a single-line ellipsis on desktop so external link icons and status chips stay inline rather than wrapping beneath long report titles, while preserving full multi-line wrapping on `<=900px` mobile cards.

## [2.3.2] - 2026-12-04

### Changed & Polished

- **Design System & System Pages**:
  - Calmed destructive controls (`button.ghost.danger` and `button.secondary.danger` avoid permanent red borders at rest, `.vdialog .danger` meets WCAG AA contrast in dark themes, `button.danger` uses `var(--bad-weak)` instead of inheriting accent fill, and `button.link.small` keeps link geometry).
  - Disabled bulk selection actions (`[data-need-selection]`) when zero rows are checked, added confirmation guards to `Clear` logs and `Delete` notification channel, and synced `Close browser` disabled state when the login browser is stopped.
  - Aligned `.acct-field` helper captions and field errors cleanly under column-2 inputs across non-workbench forms, expanded `.acct-disconnect[open]`, refined `.flash` semantic left accents, added `.to-top` bottom page clearance, wrapped `.panel-head` and `.bwr-tab` cleanly on narrow screens, and bounded `.credential-scroll` / `.deliveries-scroll` tables at `380px`.
  - Upgraded System Logs (`label.toggle` for auto-refresh, bounded segmented tabs on mobile, fallback empty copy) and Notifications (`.chip.unmet` styling, localized sample-picker `.qv` pills preserving filters, and localized Bark/ServerChan/Webhook titles).
- **Integrations (`/scan`, `/llm`, `/mcp`, `/api`, `/pojia`)**:
  - Overhauled `/scan` (`scanhandoff.go` + `scan.html`): mapped `ErrBusy` causes and `WaitingError` prefixes to localized translation keys without leaking raw English sentences, moved host free-memory status into `.scan-status`, converted the handoff toggle to `.toggle`, replaced the flat preview list with a structured copyable `.scan-preview-table`, and added select-all / state-strip pills to recent tasks.
  - Polished `/llm` (`llm.html`): placed status pills on `.llm-title-row`, fixed `.llm-config .acct-field` grid alignment, and redesigned `What it is used for` as a clean horizontal callout.
  - Refined `/mcp`, `/api`, and `/pojia`: bounded key/token tables in `.credential-scroll`, deduplicated `/api` auth badges, added `[data-api-empty]` filter feedback, added mobile heading/trail to `pojia-report.html`, and unified header sizing across integration pages.
- **Core Hunting, Intel, Reports & Email**:
  - Kept `/invites` and `/programs` touch-screen Accept actions visible, scoped `.before > ul > li` away from `.ai-rules`, fixed `<form>` nesting inside program Notes (`30-notes.css`), widened `.plist-table th.c-bounty` to `136px` so average bounty ranges do not clip, fixed `.table-wrap.tall` sticky header rule, refined table column widths and `.cards` mobile card rules for mail/disclosed/mine lists, and completed remaining `zh` translations (`nl-toggle` in `email.html`, `pay-title` in `partials/pay.html`, `change.html`, `views.js`, `watch.js`, `mailpane.js`).

## [2.3.1] - 2026-12-03

### Fixed & Improved

- **VulBox Full-Poll Latency & 429 Reduction (`vulbox`)**:
  - Added a 10-minute session-verification TTL cache (`sessionVerifyTTL`,
    cleared on auth rejection, token rotation, `KeepAlive`, and `SignInNow`,
    while keeping `ListPrograms` post-listing validation live) to eliminate
    1,500+ redundant `/web/account/basic-info` calls per full poll.
  - Skipped `/hacker/project/detail` and auto-join attempts for closed
    unjoined projects in both `FetchScopeDetail` and `FetchProgramStats`, and
    blocked `maybeAutoJoin` from attempting joins on non-open projects even if
    listing metadata was stale.
  - Added an in-memory 30-minute `projectDetailJSON` cache (bounded to 512
    entries) so `FetchProgramStats` reuses details fetched by `FetchScopeDetail`.
  - Shared one unified 1-at-a-time rate limiter (`c.pace`, `Burst: 1`) across
    both GET and POST requests against VulBox's WAF.
- **Inspectiv Session Verification TTL (`inspectiv`)**:
  - Added the same 10-minute session-verification TTL cache for `/accounts/user`
    (with context cancellation checks and immediate invalidation on 401,
    `KeepAlive`, and `SignInNow`).

## [2.3.0] - 2026-12-03

### Added

- **Platform API Coverage Backfill** (verified against live sessions and
  frontend bundles):
  - **YesWeHack invitations (`InviteLister`, `InviteAccepter`)**: Lists pending
    `program_hunter` invitations (`GET /user/invitations`), merges them into
    `ListPrograms`, reuses the cache in `ListInvites`, and accepts pending
    program invitations via `POST /user/invitations/{id}/accept`.
  - **YesWeHack test credentials (`TestCredentialFetcher`)**: Reads classic and
    email credential pools (`GET /programs/{slug}/credential-pools` and
    `GET /programs/{slug}/hunter/credentials`), claims classic pool accounts
    (`POST /programs/{slug}/hunter/ask-credentials/{pool}/classic`), and adds
    `yeswehack` bounty programs to the daily `testcreds` pass.
  - **VulBox program stats (`StatsFetcher`)**: Implements read-only
    `FetchProgramStats` over `/hacker/project/detail` (never auto-joining) to
    populate CNY bounty tables, start timestamps, requirements, and structured
    profile sections.
  - **Inspectiv payout transactions & stats enrichment**: Reads
    `/transactions/list/` and `/transactions/researcher-pending/` inside
    `FetchReports` (never touching `/submissions/{uuid}/` or `/threads/{uuid}/`)
    to enrich report payout references, statuses, and `PaidAt` dates, and
    populates `Profile.Introduction` and `Facts` in `FetchProgramStats`.
  - **Docs**: Updated [docs/platforms.md](docs/platforms.md) (including fixing the
    stale note that YesWeHack reports were not yet read).

### Improved

- **Settings › Polling (`/settings`) Redesign**:
  - Replaced the cluttered 15-row `table.schedule` grid and `<1700px` hidden
    interval status spans with a clean **grouped platform card layout**
    (`.sched-head`, `.sched-list`, `.sched-row`) unifying each platform's
    status, sign-in health, compact Quick/Full schedule pair (with status dot
    and next run time), and poll action group (`settings.html`, `21-system.css`,
    `25-accounts.css`).
  - Upgraded bare checkboxes (`label.toggle`) into pure-CSS pill toggle switches
    across Polling and Application forms (`09-forms.css`, `10-responsive.css`).
  - Consolidated `Your reports` and `Browser sync` sub-rows into one recessed
    sub-feature strip (`.sched-extras`), separated `.signin-acts` from
    status timestamps (`signin.html`), and tucked the 5-line interval essay into
    a collapsible `<details class="sched-help">`.
  - Translated `"API key"` -> `"API 密钥"` and added localized Polling schedule
    labels in `zh.json`; updated regression guards in `settings_ux_test.go`.

## [2.2.0] - 2026-12-03

### Improved

- **Canonical SVG Icon System (`layout.html`, `favicon.svg`, `accountview.go`, `workbench.go`)**:
  - Normalized stroke weights, optical padding, search stem geometry, and
    solid dot fills across existing `<symbol>` sprites, synced `login.html` &
    `favicon.svg`, and added 24 semantic icons (`#i-compass`, `#i-archive`,
    `#i-book`, `#i-bug`, `#i-radar`, `#i-shield`, `#i-lock`, `#i-key`,
    `#i-palette`, `#i-browser`, `#i-server`, `#i-cpu`, `#i-gauge`, `#i-tag`,
    `#i-columns`, `#i-layout`, `#i-calendar`, `#i-alert`, `#i-filter`,
    `#i-close`, and directional arrows).
  - Deduplicated every sidebar navigation link, column picker (`#i-columns`),
    Settings category icon, System/Integrations workbench card, and program
    readiness/action control; replaced raw ASCII/Unicode chrome (`×`, `→`,
    `←`, `↗`, `▾/▴`, `✎`, `✓`, `+/-`) and inline SVGs with sprite icons.
  - Fixed `.to-top .i` pointing left instead of up (`#i-arrow-up`), switched
    `.i` baseline to `vertical-align: -0.175em` (`01-base.css`), and fixed
    missing `.i` class on `queue.html`'s empty state star/compass icon.
- **Global Shell, Forms, & Mobile Polish**:
  - Unified `.icon-btn` base styling in `09-forms.css`, made `<select>`
    chevrons theme-adaptive, scoped `.seg` (`18-program.css`) and removed
    global `button.danger` override (`32-reports.css`), and fixed coarse-pointer
    checkbox sizing on mobile table cards (`10-responsive.css`, `26-cards.css`).
  - Refined sidebar active highlight & topbar glass balance (`02-shell.css`),
    scaled hardcoded pixel font sizes with `--fs` (`07-stats.css`,
    `25-accounts.css`, `28-logs.css`, `32-reports.css`, `33-mail.css`,
    `34-credentials.css`), and deduplicated repeated CSS rules.
- **Hunting Lists, Program Workspace, Settings & Localization**:
  - Fixed `.ov-table` responsive orphan blank cells & empty-state table on
    `/stats` (`19-overview.css`, `stats.html`), grouped `.chipbar` clusters to
    avoid orphan dividers on `/`, and localized `queue.html` gate reasons.
  - Fixed mobile `own-overview` table scope chip clipping, `.ph .metaline`
    wrapping, `.rstatus-segs` scrolling, `email.html` CTA spacing, `report.html`
    step plurals, `accounts.html` details chevrons + mobile rail scroll fade,
    and added 145 Chinese translations covering `/api`, `/mcp`, `/pojia`,
    `/scan`, `/settings`, and asset types (`zh.json`).

## [2.1.6] - 2026-12-02

### Improved

- **Settings › Application › Custom sources**: Replaced the bare textarea and
  unaligned footer with a clear explainer banner (including a direct link to
  [Add a program manually](/programs/independent/new) for one-off programs), a
  progressive-enhancement structured row editor (`Name` / `JSON URL or file
  path` rows with Add, Remove, and Plain-text toggle), quick interval presets
  (`30m`, `1h`, `6h`, `12h`, `24h`), and a collapsible HuntDeck JSON v1 schema
  guide with a copyable minimal example (`accounts.go`, `accounts.html`,
  `restart.js`, `09-forms.css`, `25-accounts.css`).
- Unified `<textarea>` surface/border styling with inputs and added breathing
  room to `.acct-foot`.

## [2.1.5] - 2026-12-02

### Improved

- HuntQueue (`/queue`): left-align the `Score` column header and cells over a
  stacked tabular-nums score with a full-width progress bar beneath it, tighten
  column width to `100px` (`padding-right: 18px`), and format mobile card rows
  cleanly (`queue.html`, `20-lists.css`, `34-decisions.css`).

## [2.1.4] - 2026-12-02

### Improved

- Forms & Methodology: render `<select>` controls consistently with a custom
  SVG chevron indicator across browsers (`09-forms.css`), preserve it in
  `.nfilters select` (`21-system.css`), and vertically align inputs, selects,
  and `32px` submit buttons in `.policy-check-form` (`18-program.css`).
- MCP Server (`internal/mcpserver`, `docs/mcp.md`, `/mcp`): add 4 missing
  read-only tools (`huntdeck_platform_stats`, `huntdeck_paid`,
  `huntdeck_reports`, `huntdeck_reports_analytics`), align `huntdeck_stats`
  schema/parameters with `/api/v1/stats`, add `mode` to `huntdeck_poll` and
  `offset` to `huntdeck_targets`, accurately classify `huntdeck_triage` as
  read-only on `/mcp`, and clean up `huntdeck_invites`/`huntdeck_targets` schemas.

## [2.1.3] - 2026-12-02

### Improved

- Settings › Application: adopt the full-width Master–Detail workbench with SVG
  category icons (`Access and security`, `Application preferences`, `Login browser`,
  `Custom sources`, `Application and diagnostics`), promote primary controls
  (`HUNTDECK_VNC`, `HUNTDECK_CHROME_HEADLESS`, `HUNTDECK_SOURCES`, `HUNTDECK_LOG_LEVEL`,
  `HUNTDECK_LOG_FORMAT`) out of collapsed accordions, render `confirm_HUNTDECK_PASSWORD`
  as a dedicated `.acct-field` row, show an active `ok` chip when access password
  protection is enabled, and add helper hints for language/browser controls.
- Themes (`Blue White` & `Tech Blue`): fix `21-system.css` `.pv-text` collision
  with palette preview cards (`13-palettes.css`) and redesign both palettes in
  `00-theme.css` with cleaner crisp light/dark surfaces and cobalt/azure accents.

### Fixed

- Chinese UI: translate `"Disabled"` (`"已禁用"`), unify `"Access password"`
  (`"访问密码"`), and translate the new placeholder and helper hints in
  [zh.json](internal/i18n/catalog/zh.json).

## [2.1.2] - 2026-12-02

### Improved

- Settings › Accounts: widen `.acct-workbench .acct-grid` to fill the right
  pane (`max-width: none`), slim down the summary strip and form vertical rhythm,
  align helper text beneath inputs on desktop, and place `Refresh connection
  status` inline with `Save and connect` so full provider forms fit cleanly
  without unnecessary vertical scrolling.
- Verification & Sign-in Progress: add animated progress indicators on `.chip.running`
  (`Signing in…`) and `Waiting for verification` (`[data-verifying]`) badges,
  report active `signing_in` platforms from `GET /settings/browser/status`, and
  handle `Sign in now` (`立即登录`) in place on Accounts, Polling, and Browser
  tabs without reloading or jumping away from the active tab.

### Fixed

- Chinese UI: fix `"Saved"` badge translation in [zh.json](internal/i18n/catalog/zh.json)
  from `"保存于"` to `"已保存"`.

## [2.1.1] - 2026-12-02

### Added

- Settings › Browser and Settings › Polling: add **Sign in now** (`立即登录`)
  button and `POST /settings/browser/signin` endpoint to clear any failed-login
  backoff or sticky rejection and trigger an immediate website sign-in across
  browser-login platforms (`platform.WebLoginTrigger`).

### Fixed

- `weblogin.Page.Fill`: clear pre-filled input values via the native setter
  before typing, fixing GObugfree Keycloak email double-typing failures
  (`the field doesn't hold what was typed`).
- GObugfree: treat Keycloak's stale-attempt restart notice (`Your login attempt
  timed out. Login will start from the beginning.`) as informational when
  the login form is visible so sign-in continues cleanly.

## [2.1.0] - 2026-12-02

Upstream alignment with `mdpsec/huntdeck` (`v1.3.1`–`v1.5.1`) adapted for
app-managed settings (`v2.0.0+`), GObugfree SSR parsing (`v2.0.2`), and full
Chinese localization.

### Added

- Paid bounties feed (`/paid` and `/api/v1/paid`) listing every bounty paid by
  HackerOne Hacktivity and Bugcrowd CrowdStream (disclosed or not), with
  filters by platform, minimum payout, disclosure state, window, and resolution
  or award time sort.
- Disclosed HackerOne report timelines (`0082_report_timelines.sql`) and full
  Bugcrowd CrowdStream history (`0083_crowdstream_history.sql`) back to 2017 for
  accurate bounty award and payment dates.
- Test credentials management (`0084_test_credentials.sql`,
  `0085_test_credential_asks.sql`, `0086_test_credential_backoff.sql`), program
  Credentials tab (`?tab=credentials`), encrypted credential storage, and
  `/api/v1/programs/{platform}/{handle}/credentials` (+ `/claim`) API endpoints
  for HackerOne and Bugcrowd, with daily claim backoff, 7-day give-up, and
  weekly quiet-program reads.
- Auto-accept invitation toggles (`H1_AUTO_ACCEPT`, `BC_AUTO_ACCEPT`,
  `IT_AUTO_ACCEPT`) in Settings › Accounts (`app_settings`).
- Full Chinese localization and API documentation (`openapi.zh.json`) for Paid
  and Test Credentials UI/endpoints.

### Fixed

- Bound host length before IDNA ASCII conversion in scope normalization.
- Eliminate package-level mutable `openapiZh` global in `internal/web` to fix a
  data race during concurrent handler initialization.
- Upgrade `golang.org/x/net` from `v0.61.0` to `v0.62.0` to resolve `GO-2026-6860`
  in HTML parsing.

## [2.0.2] - 2026-12-02

### Added

- GObugfree: parse SSR engagement detail HTML pages (in-scope and out-of-scope
  assets, CHF and multi-currency bounty tables, testing rules, qualified and
  non-qualified vulnerabilities, Legal Safe Harbor, and engagement notes) along
  with public mode HTML support.
- UI/UX: redesign Settings › Accounts into a Master–Detail workbench
  (`data-acct-workbench`) with unified status and per-provider detail panes.

### Changed

- Localization: translate HuntScore (`狩猎评分`) and HuntQueue (`狩猎队列`)
  consistently in Chinese across settings, tables, methodology, tooltips, and
  OpenAPI descriptions, with proportional CJK + `tabular-nums` chip spacing
  (e.g. `重新开放 6 小时前`).

### Fixed

- GObugfree: map paused public program badges accurately, select the enrolled
  Keycloak TOTP authenticator when multiple authenticators exist (with hardened
  credential matching), match payout reports accurately, and report KeepAlive
  session state reliably.
- UI/UX: remove redundant hover `title` tooltips on expanded sidebar links and
  fix Settings › Polling sign-in column wrapping and clipping.

## [2.0.1] - 2026-11-30

### Fixed

- Deployment and maintenance checks read private session files through the
  running container, including tmpfs mounts that Docker's archive-copy endpoint
  cannot see. Version 2.0.0 applied its data migration but failed this final check.

## [2.0.0] - 2026-11-30

### Added

- Product settings for access protection, display, browser behavior, sources and
  integrations, with connection methods and actionable setup feedback.
- Private session files for local maintenance and browser checks, generated from
  the application's access configuration without printing credentials.

### Changed

- **Breaking:** feature configuration now belongs to the application database.
  Existing encrypted overrides and environment inputs are imported once; later
  environment edits no longer control features, and reset uses product defaults.
- Account setup separates saved, waiting-to-apply and connected states; secrets
  can be retained, replaced or explicitly removed without an environment fallback.
- Notification connection details are encrypted and old plaintext records are
  migrated while preserving delivery state.
- MCP decision tools use the server's applied model configuration; clients no
  longer need a second copy of model credentials.
- This fork's default Compose flow builds the current checkout and starts without
  an `.env` file, rather than pulling an unrelated upstream image.

### Fixed

- AI settings submit their actual form fields and return to the model page.
- MCP queue and statistics tools no longer declare an empty required parameter
  that caused model providers to reject the tool definitions.
- Configuration restarts replace the HTTP MCP instance and isolate each caller's
  access credential while preserving per-instance tool budgets.
- Operational configuration reads cannot migrate data, replace keys or close
  active polls. Malformed or unreadable settings do not remove access protection.

## [1.11.1] - 2026-11-30

### Fixed

- Full deployment preserves build arguments such as Go proxy fallback lists
  instead of interpreting their separators as remote shell operators. CI stopped
  the v1.11.0 candidate before deployment; its changes are included here.

## [1.11.0] - 2026-11-30


### Added

- Ranking evidence and coverage: model revisions, data/default indicators,
  comparison populations, candidate retention and honest outcome-history status.
- Program/target-scoped handoff previews and `scan-handoff --program`; the
  reviewed set is revalidated before task creation and never becomes global work.
- Queue `program`, `scanned`, `bounty` and pagination controls across the relevant
  UI/API/CLI/MCP surfaces; `paying` retains its program-level meaning.

### Changed

- HuntScore v2 compares monetary metrics within platform and currency, excludes
  stale/undated dynamic statistics, and credits new roots at their first recorded
  appearance. Default weighting presets remain the same.
- HuntQueue v2 evaluates the complete scored candidate stream, reserves program
  representatives, uses target reward evidence and personal/platform observations,
  and keeps scores and explanations on the same bounded calculation.
- Daily ranking snapshots now replace the previous same-day set and retain model,
  preset, capture-time and eligibility provenance. Backtests use matched mature
  windows, deduplicate observed report outcomes, and retain unknown coverage.
- Stats reads its complete historical metric series together and overlaps
  independent reads; first-load work is reduced without dropping observations.

### Fixed

- Ignored, paused, unavailable or removed scope no longer lingers in recommendations;
  one-per-program pagination cannot lose projects behind a large scope.
- Scope copy/download immediately follow the typed filter and include every match;
  copy controls recover their text, icons and enabled state after failures/timeouts.
- Requirements appear before target actions, selected-target links preserve their
  return context, and expanded score details fit mobile and desktop layouts.
- Repeated eligibility queries and batch/single-program bounty lookups no longer
  pay the wrong query cost for their scope.
- Deployment waits for all active polls and refuses to recreate the container
  when the wait expires or its status cannot be reliably read.

### Security

- Unrecognized scoring explanations remain escaped text in every language.

## [1.10.7] - 2026-11-29

### Fixed

- Mobile navigation keeps language and sign-out actions inside one scrollable
  menu, above the search bar, with no overlapping header controls.
- Menu links and primary mobile controls have larger touch targets; the menu
  closes cleanly on navigation, Escape, backdrop tap and tablet rotation,
  restoring page scroll and keyboard focus.
- Mobile search no longer triggers iOS input zoom, and polling or reload
  notices wrap below the search field on narrow screens.
- Column and theme menus stay within narrow screens; the missing-program
  error now follows the selected Chinese language.

## v1.3.0 (2026-11-19)

### Added

- **Policy extraction with a model, when one is configured**: `huntdeck ai-extract`
  (or the button in Settings › Polling) asks an OpenAI-compatible endpoint for the
  rules a program's policy states, caches the answer against the policy's hash so
  the same text is never sent twice, and shows it beside the rules quoted from the
  policy — on the program page and as `ai_rules` in the API and the MCP tool. No
  page render calls a model; with no endpoint set, nothing changes.
- **Optional capabilities in Settings**, so an off-by-default feature is visible
  where a person looks: on, off, which model, how many readings are cached.
- **A text-size setting** (small, standard, large, extra large) that scales type
  rather than the layout.
- `scripts/gates.sh` and `scripts/restore-drill.sh`: the first proves the shell
  gates fail when they should, the second restores a backup into a scratch
  directory, runs `doctor` on it and compares counts with the live database.

### Fixed

- **Smoke passed on any 200.** The page checks now look for each page's own
  `data-page` marker, so a login page served for every route, or an empty shell,
  fails. A fresh install with no platforms is no longer reported as broken.
- **bench passed on an unanswered route.** A refused connection takes no time;
  `--check` counts routes that did not answer and exits 1.
- **A deploy that shipped nothing passed.** The version this run built is waited
  for and asserted against the running container.
- **English inside the Chinese interface**: the Stats cells ("32d to decision",
  "since Oct 28", an English month in the collecting line), the Settings sign-in
  column ("accepted at the last poll") and the program policy note. Text is now
  produced in templates from translation keys, which is a written rule in
  `AGENTS.md`.
- The API page claimed there are no tokens, and the token endpoints were
  registered outside `apiRoutes`, invisible to the page, the spec and every guard.
- The copy and download actions on the Changes page sat on different baselines.
- The board's queue box showed five rows of one program.

## v1.2.0 (2026-11-19)

The 1.1.1-1.1.3 tags were patch releases the same day; their fixes are below.

### Added

- **API tokens** for scripts (`/api` → API tokens): a bearer token is another
  key to the same password gate, stored only as a SHA-256 digest, shown once
  and revocable. It carries no identity, so it never grows into accounts or
  scopes.
- **HuntQueue**: targets ranked by whether they can start today and what the
  work is worth per hour, rebuilt every half hour. A `/queue` page with
  combinable filter chips, `huntdeck queue` on the command line,
  `/api/v1/queue` and an MCP tool; click a score (or pass `explain`) for the
  factor breakdown, and what the queue keeps out is listed with its reason
  rather than hidden. A snapshot of the day's scores is written once a day,
  which is what `huntdeck backtest` counts its cuts from.
- **An MCP server** over stdio (`huntdeck-mcp`): sixteen tools covering
  programs, targets, scope checks, changes, disclosed reports and the queue,
  with projections, paging and documented failure semantics.
- **An optional single access password** (`HUNTDECK_PASSWORD`) in front of
  the whole app, with a per-IP login budget and `HUNTDECK_CLIENT_IP_HEADER`
  for copies behind a proxy.
- **A Chinese interface** beside the English one, switchable in the sidebar
  and remembered; a test keeps every template string translated.
- **Maintenance commands**: `doctor` (integrity, schema, backups, and how
  fresh the polls, the queue and the score history are), `backup` (which
  reads its own archive back before trusting it), `restore` with
  `--dry-run`, `compact`, `backtest` and `ai-check`.
- `/metrics` with Prometheus counters for this process, behind the login.
- API program answers take `parts=` and page the scope, so a tool can read a
  program's facts, brief and rules in 64 KB instead of the full 155 KB.
- Guides and the reviews behind them: a daily-use order for the pages, a
  deploy runbook with a release checklist, a performance reference, and four
  independent audits with every finding resolved or accepted in writing —
  plus tests that keep the docs honest (every route, page, command, tool and
  source path the docs name is checked).

### Changed

- `/api/v1/queue` honours the page's filters (`platform`, `kind`,
  `added`, `paying`, `one`); a window that does not parse is a 400, not a
  silently ignored filter.
- The queue's quality input subtracts freshness's weighted contribution
  rather than its raw part, so a program whose strength is fresh scope is no
  longer over-penalised (migration 0064 stores the contribution per row).
- Payouts in other currencies are converted to US dollars with a fixed table
  before they are compared; the page says so, and says what happens to a
  currency the table does not know.
- A build from a tree with uncommitted work says how many files were pending,
  so two dirty builds from one commit are distinguishable.
- Deploys run the checks first and write a performance record beside the
  compose file.

### Fixed

- A table wider than its column could not be scrolled below 1601 px: the wrap
  had `overflow-x: clip`, which also removed the overflow from the page, so the
  poll history was cut off with no way to reach its right side.
- The queue's second page was unreachable: its pager sat inside a branch that
  is false on every normal day.
- `/queue?one=1&added=7d` returned 500 after "one per program" moved into
  Go without its join.
- "One per program" returned every tied row (574 rows over 114 programs);
  the tie-break is now deterministic.
- The board's footer claimed "40 targets shown" over 12 rows; it now says
  how many match the filter.
- Sign out, and the language switch, did not exist on a phone: the sidebar's
  footer was hidden below 700 px and the open menu brought back only the
  navigation.
- Relative times froze on an open page (the top bar's "Updated 5m ago", the
  queue's build time, every WHEN cell); they tick now, and a test fails if a
  relative time is printed without its timestamp.
- The light palette dropped below WCAG AA on platform tags and status chips,
  and input borders below 3:1; both measured and corrected.
- At 400% zoom the board and Changes scrolled sideways; the headers wrap and
  the pages fit their width.
- Screen-reader fixes: filter state uses `aria-current` instead of
  `aria-pressed` on links, 119 decorative icons are marked hidden, and the
  accessible names the page gave controls are translated.
- Policy extraction lost a program's real deadline when a response-time
  sentence came first, and produced invalid UTF-8 on non-ASCII policy text.
- The AI client accepted `null` as a successful answer and miscounted
  braces inside strings.
- `robots.txt`, the sitemap and `security.txt` answered with a login
  redirect; a crawler now reads `Disallow: /` instead of the login page.
- `/notifications` was a 404 (the page lives under `/settings/`), and the
  deliveries panel hid its own filters when no message had been sent yet.
- A program's "show all" scope rendered every entry; it stops at 2,000 and
  points at the export, and the client-side filter says how many rows remain.
- The notifications channel filter could not be applied without JavaScript.
- The `?` shortcut list the search box promised now opens, and `g` then a
  letter navigates, as the keyboard documentation had claimed all along.

### Removed

- A dead `missingScoreDay` helper and its test: the daily snapshot is driven
  by the server's ticker, which the helper's existence obscured.
- A stray 30 MB cross-compiled binary from the tree; `.gitignore` covers
  build outputs now.
## v1.3.0 (2026-11-25)

- Email › HuntMail › Overview lists the **top senders** of the last 7 days
  (HuntMail 1.6 or later): how much each site sent, how much of
  it was newsletters and its size, with **Block newsletters** on its row,
  or **Unblock** on one a block already covers. Beside the blocks where
  there's room.
- HuntDeck sets up and updates to HuntMail 1.6.0: its top senders, and
  fewer false codes and links (numbers in postal addresses aren't codes;
  verify and reset links need account wording).

## v1.2.0 (2026-11-24)

- Everything about HuntMail is on one page, **Email › HuntMail**, in two
  tabs: **Overview** (its numbers and your blocks) and **Setup** (its
  address, key and domains, and setting it up on Cloudflare or updating
  it). Settings no longer has an Email tab; its old addresses lead to the
  new one.
- Email: mail a platform passes on from its own domain (HackerOne's
  `@wearehackerone.com` forwarder, and Bugcrowd's, Intigriti's and
  YesWeHack's aliases) is guessed to be for the program its sender's name
  starts ("Acme" for that platform's Acme Corp), or, when the relay names
  the real sender in the subject as Bugcrowd's does, the program whose
  scope has that sender's domain.
- HuntDeck sets up and updates to HuntMail 1.5.0, whose search also
  matches the address mail arrived at, so mail forwarded in (which keeps
  the To it was first sent to) is found by the address it came to.

## v1.1.0 (2026-11-24)

- **Reports**: your own reports on HackerOne, Bugcrowd and Intigriti, read
  with the logins HuntDeck already has (titles, states, severities, dates
  and bounties; never write-ups or comments), plus reports added by hand.
  States are the same on every platform; tiles and filters show what needs
  your reply and what has gone quiet; a report's page has its timeline, and
  you can correct, snooze or mute one. Save view, My views, Customize
  columns and CSV work there as on Programs.
- **Analytics** (under Reports): acceptance and duplicate rates, reports and
  earnings by month, by severity and by platform, how triage treated the
  severities you submitted, your times against the ones programs publish,
  and your top programs, over any range. Customize arranges its boxes as
  on the Hunt board.
- A program's Overview shows your reports there, with your times against
  the program's.
- Notifications for your reports: a bounty, a new state, a program waiting
  on you (on for new channels), a severity change and a new report found.
- API: `GET /api/v1/reports` and `GET /api/v1/reports/analytics`. Command
  line: `huntdeck reports`.
- Settings › Polling: a switch per platform for reading your reports.
  Settings › Reports: after how many days without a word from the program
  a report has gone quiet (14 by default).
- **Email**: with [HuntMail](https://github.com/mdpsec/huntmail), a
  catch-all inbox on your own Cloudflare account, an Email page lists your
  mail with each program, the one-time code and links ready to copy, and
  each program gets an Email tab that makes fresh addresses for it and shows
  their mail. Mail is shown as text; HuntMail's own view opens in a new tab.
  Mail sent to other addresses names the program its sender's domain is in
  the scope of, as a guess, and without a code, the verify, reset, sign-in
  or invitation link it's about. On a wide screen a message opens beside the
  list (j and k move through it, o opens one). Page through it 30, 50 or 100
  at a time, or keep to one of HuntMail's domains; the **HuntMail** page
  shows its numbers, emails per day and mail by domain. HuntDeck sets
  HuntMail up on your Cloudflare account itself (Settings › Email: a domain
  on Cloudflare and an API token, used once and never kept), and updates it
  the same way; or enter an existing one's address and key there
  (`HUNTMAIL_URL`, `HUNTMAIL_API_KEY`, and `HUNTMAIL_DOMAINS` for the
  domains new addresses go on). With a HuntMail that tells newsletters
  apart, the Email page and the programs' Email tabs leave newsletters out:
  **Mail**, **Newsletters** and **All** switch between the rest, just them
  and everything. Blocks (on the HuntMail page, and a Block menu on every
  message) have HuntMail turn away mail from a domain (only its newsletters,
  or all of it), to an address, or to a program's addresses, as it arrives.
  HuntDeck now sets up HuntMail 1.4.0, which has both, and sorts a message's
  links (content first, the sender's own social, legal and unsubscribe links
  folded away). Mail to an address you made by hand names its program when
  the address starts with the program's name, or the sender's domain is
  named as the program is.
- The sidebar folds to its icons (the arrow at its bottom), and stays
  folded in that browser.
- Boxes side by side end level (Settings › Accounts and Display, the
  notification channel form), and form fields line up by their labels,
  with any help under the field. The channel form's event choices fill
  their rows on wide screens.

## v1.0.1 (2026-11-21)

- Phones: the Menu button's page list shows the pages' names again, not
  only their icons.
- `/programs/<platform>` (such as `/programs/hackerone/`) opens the
  Programs list narrowed to that platform, instead of a "not found" page.
- The Add program form's seed checkbox reads "Include in seeds": it has
  always covered every seed.

## v1.0.0 (2026-11-13)

The first public release.

### Platforms

- HackerOne (official Hacker API, plus its public program pages for stats;
  optional website login for private programs' stats and invitations),
  Bugcrowd, Intigriti and YesWeHack, each with your own credentials,
  **private invites included**. Logins with TOTP run in a built-in browser
  where a platform needs one; sessions are kept across restarts.
- Programs added by hand (`independent`), and custom sources: a script of
  yours writes any other platform's programs and scope as JSON.
- Polite polling: per-platform rate limits, `Retry-After`, bounded retries,
  quick polls every 15 minutes and full ones every 6 hours (editable in
  Settings), and a removal is only ever recorded from a complete listing.

### Tracking

- Scope and its history: what was added, removed or edited and when (dated
  from the platforms' own scope history where they have one), rules and
  bounty table changes with word-level diffs, status changes, announcements.
- Public program stats on every platform: bounties paid, reports received
  and valid in 90 days, average bounty, response times, hunters and
  leaderboards, Hacktivity and CrowdStream reports, with daily history.
  Estimates are marked as such; the Methodology page explains each number.
- HuntScore: which programs are best to hunt now, with its reasons.

### Web UI

- Hunt board (fresh attack surface, the week's scope changes, top picks,
  invites), Programs and Invites with a filter rail, views and column
  picker, program pages (overview, scope, policy, stats, changes, notes),
  Targets, Changes, Disclosed, Stats, the scope check, and Settings.
- Kept in the browser: a watchlist, notes on programs, named saved views,
  "new since your last visit" marks. Keyboard shortcuts (`?` lists them).
- Light and dark themes in three palettes; phone-friendly cards.

### Exports and API

- Plain-text target lists for recon tools, Burp, ZAP and Caido scope files,
  CSV, Atom feeds of changes, a bulk scope check for tool output.
- A REST API described by OpenAPI 3.1 (`/api/v1/openapi.json`) and an API
  page that sends requests for you. `/api/v2` adds, for each number, whether
  it's an estimate, where it comes from and when it last changed; program
  lists and pages, invites and `GET /api/v1/match` answer conditional
  requests (ETag, 304); `since=` lists only what changed.

### Notifications

- Discord, Telegram and webhooks, with rules per channel (event kinds,
  platforms, bounty and scope filters, tags), instant or as a daily digest,
  through an outbox that retries.

### Running it

- One container (Docker Compose or `docker run`), SQLite inside, a
  read-only root filesystem, non-root. The published image is linux/amd64;
  on arm64 (Apple Silicon, Raspberry Pi, ARM servers) build it with
  `docker compose up -d --build`.
- A new install loads the public starter seed on its first start, once, so
  it begins with months of history for the public programs
  (`HUNTDECK_SEED_URL=off` to start empty).

[Unreleased]: https://github.com/NightGlowww/huntdeck/compare/v2.21.0...HEAD
[2.21.0]: https://github.com/NightGlowww/huntdeck/compare/v2.20.2...v2.21.0
[2.20.2]: https://github.com/NightGlowww/huntdeck/compare/v2.20.1...v2.20.2
[2.20.1]: https://github.com/NightGlowww/huntdeck/compare/v2.20.0...v2.20.1
[2.20.0]: https://github.com/NightGlowww/huntdeck/compare/v2.19.2...v2.20.0
[2.19.2]: https://github.com/NightGlowww/huntdeck/compare/v2.19.1...v2.19.2
[2.19.1]: https://github.com/NightGlowww/huntdeck/compare/v2.19.0...v2.19.1
[2.19.0]: https://github.com/NightGlowww/huntdeck/compare/v2.18.0...v2.19.0
[2.18.0]: https://github.com/NightGlowww/huntdeck/compare/v2.17.0...v2.18.0
[2.17.0]: https://github.com/NightGlowww/huntdeck/compare/v2.16.1...v2.17.0
[2.16.1]: https://github.com/NightGlowww/huntdeck/compare/v2.16.0...v2.16.1
[2.16.0]: https://github.com/NightGlowww/huntdeck/compare/v2.15.2...v2.16.0
[2.15.2]: https://github.com/NightGlowww/huntdeck/compare/v2.15.1...v2.15.2
[2.15.1]: https://github.com/NightGlowww/huntdeck/compare/v2.15.0...v2.15.1
[2.15.0]: https://github.com/NightGlowww/huntdeck/compare/v2.14.5...v2.15.0
[2.14.5]: https://github.com/NightGlowww/huntdeck/compare/v2.14.4...v2.14.5
[2.12.0]: https://github.com/NightGlowww/huntdeck/compare/v2.11.0...v2.12.0
[2.11.0]: https://github.com/NightGlowww/huntdeck/compare/v2.10.3...v2.11.0
[2.10.3]: https://github.com/NightGlowww/huntdeck/compare/v2.10.2...v2.10.3
[2.10.2]: https://github.com/NightGlowww/huntdeck/compare/v2.10.1...v2.10.2
[2.10.1]: https://github.com/NightGlowww/huntdeck/compare/v2.10.0...v2.10.1
[2.10.0]: https://github.com/NightGlowww/huntdeck/compare/v2.9.0...v2.10.0
[2.9.0]: https://github.com/NightGlowww/huntdeck/compare/v2.8.4...v2.9.0
[2.8.4]: https://github.com/NightGlowww/huntdeck/compare/v2.8.3...v2.8.4
[2.8.3]: https://github.com/NightGlowww/huntdeck/compare/v2.8.2...v2.8.3
[2.8.2]: https://github.com/NightGlowww/huntdeck/compare/v2.8.1...v2.8.2
[2.8.1]: https://github.com/NightGlowww/huntdeck/compare/v2.8.0...v2.8.1
[2.8.0]: https://github.com/NightGlowww/huntdeck/compare/v2.7.3...v2.8.0
[2.7.3]: https://github.com/NightGlowww/huntdeck/compare/v2.7.2...v2.7.3
[2.7.2]: https://github.com/NightGlowww/huntdeck/compare/v2.7.0...v2.7.2
[2.7.0]: https://github.com/NightGlowww/huntdeck/compare/v2.6.5...v2.7.0
[1.10.7]: https://github.com/NightGlowww/huntdeck/compare/v1.10.6...v1.10.7

[1.11.0]: https://github.com/NightGlowww/huntdeck/compare/v1.10.7...v1.11.0

[1.11.1]: https://github.com/NightGlowww/huntdeck/compare/v1.11.0...v1.11.1

[2.0.0]: https://github.com/NightGlowww/huntdeck/compare/v1.11.1...v2.0.0

[2.0.1]: https://github.com/NightGlowww/huntdeck/compare/v2.0.0...v2.0.1

[2.0.2]: https://github.com/NightGlowww/huntdeck/compare/v2.0.1...v2.0.2
[2.13.0]: https://github.com/NightGlowww/huntdeck/compare/v2.12.0...v2.13.0
[2.13.1]: https://github.com/NightGlowww/huntdeck/compare/v2.13.0...v2.13.1
[2.14.0]: https://github.com/NightGlowww/huntdeck/compare/v2.13.1...v2.14.0
