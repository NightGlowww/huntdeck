# Application-owned configuration

Version 2 makes configuration part of the product. A new installation starts
without an environment file; accounts and optional features are configured on
their pages, and access protection and instance preferences live on Settings ›
Application. The data volume carries configuration across restarts.

## Ownership and upgrade

The encrypted app_settings table replaces environment overlays. Initialization
imports existing encrypted values, explicit clears, legacy environment inputs,
files and aliases exactly once. Existing saved values win. The import and its
completion marker share one transaction; old overlay rows are removed only
after the new state is valid. A clear or reset never revives an environment value.

Display timezone and platform polling retain their existing preference owners.
Migration preserves effective schedules and the login browser's previous clock.
Only process/image locations and the read-only deployment boundary remain
bootstrap inputs. An unavailable access password cannot become an empty gate.
Existing ciphertext prevents automatic replacement of a missing encryption key.

Notification connection JSON uses the same key, with ciphertext bound to its
channel ID and type. Legacy plaintext is migrated without changing delivery
state; unreadable channels remain visible for repair and are not sent.

## Product behavior

Forms distinguish saved settings, waiting for synchronization to finish,
applying settings, and observed connection health. Blank secret inputs retain
saved values; replacement and explicit disconnect are separate actions. Errors
retain the draft in the browser and show the relevant next action without
printing provider responses, secret values or environment instructions.

AI fields belong to the real save form. Model tests wait for the saved settings
to apply. HTTP MCP instances follow the running configuration's lifetime;
stdio model tools delegate to that instance. Caller credentials remain local
to their request, and internal API requests use the actual listener, never a
caller-supplied hostname.

Maintenance uses a private session file minted by the local read-only CLI.
These readers do not initialize configuration, migrate databases or mark polls
abandoned. The pre-version-2 upgrade bridge requires an explicitly unsupported
CLI and provably unmigrated schema; a damaged modern installation never falls
back to an old password.

## Verification for the version 2 release

- Complete make check passed: 433 Web tests/examples/fuzz seeds, all other
  packages with race detection, formatting, vet/lint, vulnerability reachability,
  translations and shell failure gates.
- Native Chrome form acceptance passed 33 checks, plus 13 focused application-tab
  checks: actual save/submitter behavior, same-value reconnect, disconnect,
  retained secondary credentials, two-factor setup, access-password application,
  sign-in return, model configuration, empty/error states and narrow layouts.
  Synthetic providers recorded no external requests.
- The hardened image started with no functional environment variables and no
  network. Product HTTP forms configured its access password and language.
  Both survived a container restart; anonymous access was refused, a session
  generated from storage worked, and secrets did not return in HTML.
- An isolated schema-80 upgrade preserved all 109 effective configuration fields,
  schedules, browser timezone, key and existing preferences. Counts and keyed
  content fingerprints matched across 36 business tables. Twenty legacy overlays
  became application configuration; 30 imported values were encrypted.
  Removing all functional environment inputs from the reader produced the same
  result. Five synthetic notification channel types preserved logical content
  and metadata through encryption.
- Failure guards were proved with deliberately broken implementations: revived
  environment values, replacement keys, detached form fields, wrong submitters,
  stale connection success, shared MCP credentials, redirected internal API
  targets, implicit process proxies and an empty MCP required-property name.
- Linux exercised 56 actual deployment-script scenarios, including old installs,
  blocked active polls, unavailable credentials and damaged migration metadata.

Production cutover must verify stored configuration against the private migration
reference before removing legacy deployment inputs, then repeat verification
after recreation. The exact deployed version, commit and verification result
belong in the published release notes. Previous database/key and encrypted
environment backups are kept together for rollback.

The first production rollout exposed a Docker integration difference: its archive
copy endpoint did not see the session file inside the running container's tmpfs.
The application and migration were healthy, while the post-deployment smoke
correctly failed. Version 2.0.1 transfers the bounded private file from inside
the running mount namespace, keeps its contents out of terminal output, and
retains permission, type, size, authentication and cleanup checks.
