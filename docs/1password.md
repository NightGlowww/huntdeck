# 1Password

HuntDeck treats 1Password as a first-class secret store for bug bounty
operations. Instead of keeping plaintext platform credentials, API tokens,
notification webhook URLs, or claimed program test accounts in SQLite,
HuntDeck can resolve them at runtime from **1Password Vaults** and
**1Password Environments**, and optionally unlock the **1Password Chrome
extension** inside the login browser for autofill and Passkey/WebAuthn
sign-ins.

## Architecture overview

Three 1Password capabilities fit together inside HuntDeck's single container:

| Capability | Role in HuntDeck | Mode required |
|---|---|---|
| **Vaults** (`op://` references) | Store platform logins, TOTP seeds, API tokens, integration keys, notification secrets, and synced program test credentials. Only encrypted `op://` references are saved in SQLite; raw values are resolved in memory. | Service Account or Connect |
| **Environments** (`HUNTDECK_1PASSWORD_ENVIRONMENT`) | Supply automatic fallback values for unset platform and integration settings using a flat secret map managed in 1Password. Explicit values saved in HuntDeck (including `op://` bindings) always take precedence over Environment values. | Service Account |
| **Chrome extension** (`HUNTDECK_CHROME_1PASSWORD_EXT`) | Pre-installed inside the login browser (**Sync & accounts › Login sessions**) for interactive autofill and Passkey/WebAuthn sign-ins. Disabled by default so no unexpected outbound calls happen until you opt in. | Optional, independent |

### Why Service Account / Connect instead of push approval

1Password's Agentic Autofill push-approval OAuth protocol is a closed partner
program and is not open to self-hosted installations. Service Accounts use the
official pure-Go 1Password SDK and work across Individual, Family, Teams, and
Business plans inside HuntDeck's single container without an extra daemon.
Self-hosted **1Password Connect** servers are also supported for Vaults.

## 4-step Service Account setup wizard

To connect HuntDeck with full Vault and Environment support:

1. **Set up your service account** — Create a Service Account in 1Password
   dedicated to HuntDeck (for example `HuntDeck`).
2. **Vault access** — Grant access to a dedicated vault (for example
   `HuntDeck`). Use **read-only** if you only resolve `op://` bindings; grant
   **read/write** on that dedicated vault if you also want **Move to
   1Password** or program test credential sync.
3. **Environments access** — *(Optional, Service Account mode only)* Grant
   access to a dedicated 1Password Environment (for example `huntdeck-prod`)
   so unset allow-listed platform and integration fields can load
   automatically.
4. **Save service account token** — Copy the generated `ops_…` token, open
   **/1password** (or **Sync & accounts › Account connections › 1Password**), enter the token
   along with any optional default vault, Environment name/ID, or test
   credentials vault, save, and click **Test connection**.

### Alternative: 1Password Connect Server

If you already run a self-hosted 1Password Connect server inside your private
network, switch **Connection mode** to `connect` and supply:

- **Connect server address** (`HUNTDECK_1PASSWORD_URL`, e.g.
  `https://connect.example.com`)
- **Access token** (`HUNTDECK_1PASSWORD_TOKEN`, Connect bearer token)
- **Proxy** (optional `HUNTDECK_1PASSWORD_PROXY`, HTTP(S) or SOCKS5)

> [!NOTE]
> 1Password Environments require Service Account mode. Connect mode supports
> Vault browsing, `op://` resolution, verification, discovery, migration, and
> test credential sync when the Connect token has write permission.

## The `/1password` hub page

Open **1Password** in the sidebar under **Integrations** (path `/1password`,
also linked from the Integrations workbench card and **Sync & accounts › Account connections ›
1Password**) to manage everything in one place:

- **Status strip** — Connection provider and state, total bindings, healthy vs.
  failing reference counts, configured Environment name, and Passkey extension
  state.
- **Unified secret inventory matrix** — One table across all nine platforms,
  integration groups (`HuntMail`, `Network and login browser`,
  `AI policy extraction`, `POJIA reports`, `Scan handoff`, `Decision model`),
  and notification channels, showing each secret's source (`op://` reference,
  Environment fallback, or local encrypted SQLite), last verification result,
  and quick links to edit or bind.
- **Verify all bindings** — Resolves every stored `op://` reference across
  `app_settings` and `notify_channels` in one batched pass and displays
  per-reference pass/fail health without returning any secret value.
- **Auto-discover & bind** — Scans a chosen vault for items matching HuntDeck
  platforms and integration groups, proposes field mappings, and saves the
  selected immutable UUID `op://` references atomically.
- **Move to 1Password** — Copies locally saved secrets from a platform or
  integration card into a writable vault (with confirmation), verifies each
  newly created `op://` reference resolves cleanly, and only then replaces the
  local value in SQLite. Read-only tokens leave local values untouched and
  report HTTP 403.
- **Environment preview & export** — Lists secret names and concealment flags
  present in `HUNTDECK_1PASSWORD_ENVIRONMENT` using `reveal=false` previews (raw
  values are never returned to the browser) and exports eligible existing
  fields into the configured Environment when explicitly triggered.
- **Sync held test credentials** — Upserts held, decrypted program test
  credential sets from SQLite into the target vault in one batch.
- **Passkey extension card** — Shows whether the pre-installed 1Password
  Chrome extension is enabled (`on`/`off`), linking directly to **System ›
  Application & security › Login browser** and **Sync & accounts › Login sessions**.

## Connect platform logins

1. Connect a Service Account or Connect server on **/1password**. Use a
   dedicated vault containing just the platform items you want to share.
   [1Password Service Accounts](https://developer.1password.com/docs/service-accounts/get-started/)
   cannot access built-in Personal, Private, Employee or default Shared vaults.
   Read Items is sufficient for signing in.
2. Open **Connect platform logins**. HuntDeck matches the selected vault's
   items by platform name or site. Review the accounts and choose **Connect
   selected accounts**. HuntDeck checks the whole selection before saving
   references, turns off public-only mode for those accounts and requests
   verification after the settings apply. Other integrations stay unchanged.
3. Review **Sync & accounts › Account connections** for the platform's sign-in result. **Verify
   all bindings** checks access to the vault fields. A successful platform
   sign-in is a separate check.

Use one Login per platform, with a username or email, password and, when
enrolled, a native one-time password field. Give API fields the names below
when the platform requires them. Multiple matches, incomplete fields or
additional saved credentials such as an older session token require a choice
in **Sync & accounts › Account connections › Bind from 1Password**. This keeps two accounts'
credentials separate.

| Platform | Credentials for automatic matching |
|---|---|
| Bugcrowd, YesWeHack, VulBox, GObugfree, CyberBay | Login and optional authenticator |
| Inspectiv | Login |
| HackerOne | `H1_USERNAME` and `H1_TOKEN`, plus optional website login and authenticator |
| Intigriti | `IT_TOKEN`, plus optional website login and authenticator |
| IssueHunt | `IH_API_KEY` |

For CyberBay, a phone login can use `+<country>-<number>` or the
space-grouped international format used by 1Password. Include the country
code and a separator before the national number.

HuntDeck reuses valid sessions. At a new sign-in, each bound website password
and authenticator code is read on demand. Rotate them in the same item and
keep its field IDs. A failed lookup stops that sign-in without submitting a
cached password or an expired code. API keys, account names and pasted
sessions are loaded when settings apply. Refresh the 1Password configuration
after changing those fields. The HuntDeck access password stays local.

## Service account request limits

In **1Password › Connection & automation › Service account limits**, use
the CLI example with the service account name to check the remaining requests
and reset times. The [hourly allowance is per token and daily usage is shared
across the account](https://www.1password.dev/service-accounts/rate-limits).
A full binding check contacts the provider. The status page uses local
configuration and startup state.

The Accounts and Browser tabs show **Get code** for bound authenticators.
Opening either page reads no codes from the vault. A click requests just that
field. The code disappears at expiry and the page does not request another.
Automatic login still requests its own code at the verification step.
Local setup keys keep their countdowns.

## Bugcrowd sign-in

Use the **one-time password** field on the 1Password Login item for the
Google Authenticator method already enrolled on your Bugcrowd account.
A saved passkey alone cannot supply that code. The Chrome extension can
stay off for this flow.

1. Connect a Service Account or Connect server on **/1password**. Read
   access to the vault containing the Login item is enough.
2. Open **Sync & accounts › Account connections › Bugcrowd › Bind from 1Password** and
   select the vault and Login item.
3. Check the mappings for email, password and **BC_TOTP_SECRET**. Choose
   the one-time password field for the last one. Click **Apply bindings**,
   then **Save and connect**.

The picker and automatic discovery use a live [OTP reference](https://developer.1password.com/docs/sdks/load-secrets/)
such as `op://vault-id/item-id/field-id?attribute=otp`. HuntDeck requests
a fresh code at the verification step. A valid session skips this step.
Local setup keys and existing references to a Base32 key or
`otpauth://totp/` URI still work. To switch an existing key binding to
live codes, reselect the native one-time password field and save. Never
paste a changing six-digit code into the setup key field.

If Okta starts with a passkey, HuntDeck chooses **Verify with something
else** and selects **Google Authenticator**. Accounts that only offer
**Bugcrowd Legacy OTP** can still use that method. If neither method is
offered, complete verification in **Sync & accounts › Login sessions**. If the code
cannot be retrieved, check **/1password › Verify all bindings**.

## Program test credential sync

HuntDeck can save held program test accounts (from HackerOne, Bugcrowd, and
other credential-bearing programs) into 1Password as `LOGIN` items:

- **Target vault** — Set `HUNTDECK_1PASSWORD_CREDS_VAULT` to a dedicated
  writable vault name or ID. When unset, HuntDeck falls back to
  `HUNTDECK_1PASSWORD_VAULT`.
- **Automatic sync** — Enable `HUNTDECK_1PASSWORD_AUTO_SYNC_CREDS` so newly
  claimed or rotated program test credentials are automatically upserted to
  1Password right after `SaveTestCredentials` commits. Sync callback errors are
  logged with redaction and never roll back the local save.
- **Manual sync** — Click **Save to 1Password** on any held set inside a
  program's **Credentials** tab (with an optional vault picker), run **Sync
  held test credentials** on `/1password`, or run:

```sh
docker compose exec huntdeck /huntdeck onepassword sync-creds
```

Synced items are titled `[HuntDeck] <Program Name> — <Scope>`, matched
deterministically via a `huntdeck:cred:…` tag, and tagged with `huntdeck`,
`huntdeck-test-cred`, `platform:<platform>`, and `program:<handle>`. Primary
`USERNAME`/`PASSWORD` fields, a sorted `Test Credentials` section (concealing
keys matching password/secret/token/key/otp/totp/pin/cookie), deduplicated
scope/program URLs, and notes (details, instructions, claimed/rotated dates)
are written while preserving existing custom fields, Passkeys, and extra URLs.

## Configuration reference

Configure 1Password in the web UI (`/1password` or **Sync & accounts › Account connections ›
1Password**). Legacy environment variable names exist only for one-time import
(see [configuration.md](configuration.md)):

| Setting | Default | Purpose |
|---|---|---|
| `HUNTDECK_1PASSWORD_PROVIDER` | `service_account` | `service_account` (pure-Go SDK) or `connect` (self-hosted Connect server) |
| `HUNTDECK_1PASSWORD_TOKEN` | — | Service Account token (`ops_…`) or Connect bearer token |
| `HUNTDECK_1PASSWORD_URL` | — | Connect server HTTP(S) URL (`connect` mode only) |
| `HUNTDECK_1PASSWORD_VAULT` | — | Optional default vault name or ID |
| `HUNTDECK_1PASSWORD_ENVIRONMENT` | — | Optional 1Password Environment name or ID (`service_account` mode only) for automatic fallback of unset allow-listed fields |
| `HUNTDECK_1PASSWORD_CREDS_VAULT` | — | Optional dedicated writable vault for synced program test credentials; falls back to `HUNTDECK_1PASSWORD_VAULT` |
| `HUNTDECK_1PASSWORD_AUTO_SYNC_CREDS` | `false` | Automatically save newly claimed or rotated program test credentials to 1Password |
| `HUNTDECK_1PASSWORD_PROXY` | — | Optional HTTP(S) or SOCKS5 proxy for 1Password Connect requests |
| `HUNTDECK_CHROME_1PASSWORD_EXT` | `false` | Enable the pre-installed 1Password Chrome extension in **Sync & accounts › Login sessions** for autofill and Passkey sign-ins |

## Command line

See [cli.md](cli.md) for the full CLI reference. All `huntdeck onepassword`
subcommands respect redacted output and never print raw secrets, tokens, or
Environment values:

```sh
docker compose exec huntdeck /huntdeck onepassword status        # provider, vault, environment, extension, binding counts
docker compose exec huntdeck /huntdeck onepassword verify        # resolve and verify every stored op:// reference
docker compose exec huntdeck /huntdeck onepassword vaults        # list accessible vaults (IDs and titles only)
docker compose exec huntdeck /huntdeck onepassword environments  # list accessible Environments (Service Account mode)
docker compose exec huntdeck /huntdeck onepassword sync-creds    # upsert all held program test credentials into 1Password
```

`huntdeck doctor` also checks 1Password reachability and verifies stored
`op://` references across `app_settings` and `notify_channels`.

## REST API

All endpoints sit behind the same optional access password / API token gate and
return `Cache-Control: no-store`. None ever serialize raw secret values, TOTP
codes, tokens, or Environment values. See [api.md](api.md) for examples.

| Endpoint | Method | Description |
|---|---|---|
| `/api/v1/status` | `GET` | Optional local provider summary, readiness, binding counts and configuration flags |
| `/api/v1/accounts` | `GET` | Per-platform sign-in state, binding count, report and standing freshness |
| `/api/v1/1password/status` | `GET` | Local client state, provider, configured vault and Environment flags, binding counts and redacted startup errors |
| `/api/v1/1password/verify` | `POST` | Live verification. Use `?platform=bugcrowd` to check only one platform. Without a selector, checks all settings and notification bindings |

## GObugfree sign-in

When a one-time code comes from 1Password, HuntDeck prefers the unique
authenticator labeled **1Password**. If the only choices are a legacy
**HuntDeck** device and one other enrollment, it selects the latter.
For ambiguous lists it keeps the site's selection. With a local setup key
it keeps the existing HuntDeck device preference. The login submits one
code and never cycles through enrollments.

## MCP tools

The HTTP and stdio transports expose [the same tools](mcp.md).
Use `huntdeck_accounts` and `huntdeck_onepassword_status` for local status
without using 1Password quota. The `ready` state reports a loaded client with
no startup errors. It does not test access to a remote vault.

For a live check, call `huntdeck_onepassword_verify` with
`{"platform":"bugcrowd"}`. Omitting the selector checks all stored references.
Results exclude secret values and raw references.

## Security model and fail-closed guarantees

- **`HUNTDECK_PASSWORD` is local-only.** The HuntDeck access password never
  accepts `op://` references and is excluded from 1Password Environments, so
  the login gate stays self-contained even if 1Password is unreachable.
- **Strict Environment field allow-list.** `IsOnePasswordEnvironmentField`
  permits fallback only from editable fields across the nine platforms and six
  integration groups (`huntmail`, `network`, `ai`, `pojia`, `scan`, `jev`). It
  explicitly excludes `GroupOnePassword`, `HUNTDECK_PASSWORD`,
  `HUNTDECK_ALLOWED_HOSTS`, and `HUNTDECK_READ_ONLY`.
- **Masked previews (`reveal=false`).** The UI and API preview Environment
  entries with `reveal=false` (names and concealment flags only). On the Go
  structs, `ItemField.Value`, `ItemField.TOTP`, `Item.Fields`, and
  `EnvironmentSecret.Value` are tagged `json:"-"`.
- **Fail-closed proxies.** If `HUNTDECK_PROXY` or `HUNTDECK_JEV_PROXY` fails to
  resolve from 1Password, HuntDeck refuses to silently bypass the proxy over
  direct egress (`HUNTDECK_PROXY` is set to `1password-unresolved.invalid:1`;
  `HUNTDECK_JEV_KEY` and `HUNTDECK_JEV_PROXY` are both cleared).
- **Per-platform failure isolation.** If one platform's `op://` reference fails
  to resolve, its paired credential fields are cleared in memory for that run
  so literal `op://` strings are never sent to a platform, while all other
  platforms continue starting and polling normally.
- **Read-only install isolation.** On read-only instances
  (`HUNTDECK_READ_ONLY`), 1Password integration, `HUNTDECK_1PASSWORD_ENVIRONMENT`,
  `HUNTDECK_1PASSWORD_CREDS_VAULT`, `HUNTDECK_1PASSWORD_AUTO_SYNC_CREDS`, and
  `HUNTDECK_CHROME_1PASSWORD_EXT` are rejected/disabled, and `/1password` plus
  `/settings/1password/*` routes are hidden.
- **Zero secret echoing.** Tokens, resolved field values, TOTP codes, and
  synced test credentials are redacted from all HTTP responses, logs, doctor
  output, and error messages.
- **Opt-in login browser extension.** Chrome launches with
  `--disable-extensions` unless `HUNTDECK_CHROME_1PASSWORD_EXT` is enabled. The
  baked managed policy pre-installs extension ID
  `aeblfdkhhhdcdjpifhhbdiojplfjncoa`, and unlocked state lives inside
  `/data/chrome/browser` (`0700`). Use a dedicated minimal-privilege 1Password
  account for the login browser.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| HTTP 403 / write denied on migration or credential sync | The Service Account or Connect token is read-only for that vault. Grant write access on a dedicated vault (or set `HUNTDECK_1PASSWORD_CREDS_VAULT` to a writable vault). Existing local values remain untouched. |
| Environments tab or `onepassword environments` says unsupported | 1Password Environments require `service_account` mode; `connect` mode supports Vaults only. |
| A platform fails to poll after saving an `op://` binding | Run **Verify all bindings** on `/1password` or `huntdeck onepassword verify` to see which reference failed and check vault access for the Service Account token. |
| All platform requests fail with `1password-unresolved.invalid:1` | `HUNTDECK_PROXY` is bound to an `op://` reference that failed to resolve. HuntDeck failed closed rather than leaking traffic direct. Fix the proxy binding and retry. |
| 1Password routes return 404 | The instance is running with `HUNTDECK_READ_ONLY=true`; 1Password is intentionally disabled on read-only copies. |
