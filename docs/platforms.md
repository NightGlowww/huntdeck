# Platforms

What HuntDeck reads from each platform, and how.

- **HackerOne** uses the official Hacker API with your API token. Program
  stats (bounties paid, reports resolved, the share answered on time, bounty table)
  aren't in that API, so they come from the GraphQL endpoint behind
  hackerone.com program pages, asked anonymously about once a day (three
  programs per request, one request a second). That endpoint is unofficial:
  if HackerOne changes it, stats stop updating and polls carry on. The
  same endpoint, also anonymously, gives each disclosed report's timeline
  once (three reports per request, one request a second): when it was
  resolved and when its bounty was awarded, which Hacktivity doesn't say
  once a report is public. The first polls after an upgrade read the
  reports already stored, newest first (300 per quick poll, 3,000 per full
  poll: about 11,000 reports in all, so a few hours); after that, only
  newly disclosed ones.
  With the website login, the same endpoint also reads the test
  credentials a program hands out for scope entries, and the set you
  claimed for each, when the API asks for a program's and once a day for
  bounty programs (one request, kept 6 hours). As a hacker would, HuntDeck
  claims a set ("Get credentials") where a pool has some left and you hold
  none, and answers a program's credential question once with two of your
  `@wearehackerone.com` aliases when it asks only who you are; one asking
  for more is left to you. Each claim or answer is one request, then one
  read to see what came back. A claim that gets no set is tried at most
  daily and given up after a week; a program with nothing new for a week
  is read weekly.
  Bugcrowd (rewarded reports, average payout, validation time) and
  YesWeHack (reports submitted, first response) stats come from their
  program pages, one request per program a day. Intigriti's API has none,
  so its stats (total paid, average payout, reports submitted and accepted)
  come from the public program pages on app.intigriti.com, read without your
  token: one request for the list plus one per public program a day (about
  170, roughly 250 KB each). That is unofficial too; programs you have to
  apply to have no public page. Each day's numbers are kept, and program
  pages chart them. Where a platform publishes only all-time totals
  (YesWeHack, Intigriti), the 90-day figures are worked out from the saved
  totals: estimates (≈) until there are 90 days of them. With the Intigriti
  website login, each program's leaderboards (last 90 days and all time; two
  more requests per program a day) give those estimates from the first day:
  the all-time totals × the share of the program's reputation points earned
  in the last 90 days. Past months' leaderboards, a year back (one request a
  month per program, spread over the first few days, then one a month),
  estimate valid reports per month from before HuntDeck saved the program's
  totals. Only the sums are kept, never who is on them.
- **Bugcrowd** has no researcher API. HuntDeck signs in in its login browser, as you
  would (Bugcrowd's Okta login, with your password and authenticator code), and
  reads the same JSON the website loads. This is unofficial: it can break when
  Bugcrowd changes their site, and automated access may not be covered by
  Bugcrowd's terms. Keep `BC_RATE` low and use it for your own account only.
  If Okta starts with a security key, HuntDeck switches to Google
  Authenticator when available. It accepts Bugcrowd Legacy OTP on older
  accounts. You can [bind the one-time password in 1Password](1password.md#bugcrowd-sign-in)
  to supply the code at verification time.
  HuntDeck checks the session before and after each listing, so an expired
  session can never make your private programs look removed. Some programs
  (many US-government VDPs, for example) withhold scope from logged-in
  accounts until you accept their terms on bugcrowd.com; HuntDeck lists them
  without scope until you do. Accepted reports come from each program's
  CrowdStream: the last six months, read weekly, and older reports that
  were disclosed, back to 2017, read once per program (in full polls, 50
  programs at a time, one request per 20 reports). Paid lists the older
  ones' bounties; a program's stats count its six months only.
  Test credentials come from the brief's Credentials section
  (`credentials.json`), when the API asks for a program's and once a day
  for the programs you're in: HuntDeck presses "Get credentials" when a set
  is available (or yours can be topped up) and "Request credentials" when
  none are left, once, with the brief page's own form token. A "Get
  credentials" that gets no set is tried at most daily and given up after
  a week; a program with nothing new for a week is read weekly.
- **Intigriti** uses the official researcher API with a personal access token,
  plus its public program pages for stats (see above). With `IT_EMAIL` and
  `IT_PASSWORD`, a daily browser sync reads the logged-in web app instead,
  with your account, as the website does: unofficial in the same way as
  Bugcrowd, about three requests per program a day. If its Chrome login
  fails (the login page now and then takes Chrome for a bot), the sync runs
  again after 1 hour, then 2, 4, 8 and 16 hours, until it signs in; a
  refused password isn't retried before a restart.
- **YesWeHack** uses the API its website uses (`api.yeswehack.com`), logging in
  with your email, password and authenticator code like the website does.
  Unofficial in the same way as Bugcrowd. Pending program invitations
  (`/user/invitations`) are listed and can be accepted from HuntDeck, and
  programs' classic credential pools (`/programs/{slug}/credential-pools`,
  `/programs/{slug}/hunter/credentials`) are read and claimable alongside
  HackerOne and Bugcrowd.
- **VulBox (漏洞盒子)** uses the JSON API behind `www.vulbox.com` and
  `user.vulbox.com` (`vapi.vulbox.com`). Unofficial in the same way as
  Bugcrowd: keep `VB_RATE` polite (default `1/s`) behind Alibaba Cloud WAF.
  Sign in via the login browser (`VB_ACCOUNT`, `VB_PASSWORD`, optional
  `VB_TOTP_SECRET` — turn on `HUNTDECK_VNC=true` if an image CAPTCHA appears,
  as HuntDeck never bypasses CAPTCHAs) or paste `VB_SESSION` (`vulbox_token`
  or `Cookie` header). Note that VulBox may enforce a single active web login
  (`code: 401004`), so reusing your browser's `vulbox_token` avoids signing
  out another session. With `VB_AUTO_JOIN=true` (the default), HuntDeck
  confirms eligible projects and signs participation agreements so scope is
  unlocked; projects that require freezing a cash deposit (`take_margin`) or
  consuming a ticket (`use_ticket`) are always skipped for safety. Bounties
  and reports are stored and shown in CNY (`¥`), and authenticated stats polls
  read CNY reward tables, start dates, requirements, and project profile
  sections (`/hacker/project/detail`).
- **IssueHunt** uses its REST API (`api.issuehunt.io`) with a User API key
  (`IH_API_KEY`, created in `issuehunt.io` › Preferences › API) or in
  public-only mode (`IH_PUBLIC_ONLY=true`). Monetary bounties and reports are
  stored and shown in JPY (`¥`), while point-only internal programs are
  marked as non-paying. Programs requiring an application withhold scope until
  approved.
- **GObugfree** uses the JSON endpoints on `app.gobugfree.com` (`Accept:
  application/json`), authenticating either with a browser login through
  Keycloak (`GBF_EMAIL`, `GBF_PASSWORD`, optional `GBF_TOTP_SECRET`), an OAuth
  token/refresh token or session cookie (`GBF_TOKEN`), or public-only mode
  (`GBF_PUBLIC_ONLY=true`). Bounties are typically in `CHF` (as well as `EUR`
  and `USD`). Pending invitations can be accepted from HuntDeck, and locked
  programs withhold scope until verification or NDA requirements are met.
  Keycloak can offer multiple authenticators. See
  [GObugfree sign-in](1password.md#gobugfree-sign-in) for device selection.
- **Inspectiv** uses the researcher DRF JSON API behind `app.inspectiv.com`
  (`api.bounty.inspectiv.com/api`). It has no public listing; authenticate via
  the login browser (`INS_EMAIL`, `INS_PASSWORD` — turn on `HUNTDECK_VNC=true`
  if a reCAPTCHA challenge appears, as HuntDeck never bypasses CAPTCHAs) or
  paste `INS_TOKEN` (the 40-hex token from `localStorage`). Bounties and
  reports are stored in USD (`$`), with program stats including company
  introductions, start dates, and reward tables.
- **CyberBay** uses the API behind `community.cyberbay.tech`
  (`api.cyberbay.tech`, `/userservice/*`, `/bountyservice/*`, and
  `/rewardservice/*`). Authenticate with your email or an international phone number
  (country code separated by a space or hyphen) and password (`CB_EMAIL`, `CB_PASSWORD`, optional `CB_TOTP_SECRET` — via direct
  sign-in or the login browser; open Sync & accounts › Login sessions to solve any reCAPTCHA
  live), or paste `CB_TOKEN` (`accessToken` or `Cookie` header from your
  browser). Pending invitations and program rules/terms can be accepted from
  HuntDeck (`participate` / `instruction`). Bounties, program stats, standing,
  and reports are stored in the program/payout currency (typically `USD`).
- **Your own reports** are read on full syncs and at most hourly on quick syncs (Sync & accounts ›
  Polling schedule switches them off per platform). HackerOne: the Hacker API's list
  of your reports (100 a page), a report's activities when it changed, and
  your earnings. Bugcrowd: your submissions as the website lists them (25 a
  page), and a submission and its activity feed when it changed. Bugcrowd's
  feed gives a changed priority's new value, never the old one, so the
  priority you submitted at is the default of the VRT entry you picked
  (from the VRT bugcrowd.com serves, read once a poll): the report's own
  while it never changed, else the one its revisions show (one more
  request, only for a report whose VRT triage changed). For a duplicate,
  HackerOne's API names the original but won't show it; with the website
  login (`H1_EMAIL`, `H1_PASSWORD`) one GraphQL request per duplicate reads
  what the report page's "Duplicate of" box shows: the original's severity,
  CVSS score, submission date and state. Bugcrowd's activity feed gives a
  duplicate's original's title, target, submission date and VRT entry, never
  its ID, state, bounty or priority: triage moves the duplicate to that
  entry as it marks it, and HuntDeck takes the entry's default priority as
  the original's; for an entry whose priority varies (such as SSRF), the
  priority triage set on the duplicate as it marked it. Intigriti names the
  original and shows nothing more; a duplicate of one of your own reports,
  on any platform, takes its original from that report. Intigriti:
  the logged-in web app's submissions (so they need `IT_EMAIL` and
  `IT_PASSWORD`), a submission when it changed, and with the API token your
  payouts' dates. At most 100 reports' details a poll, so a long history is
  read over the first few. A payout page shorter than requested advances
  the offset by its actual length when the reported total indicates more.
  YesWeHack combines your reports and collaborator reports. VulBox merges
  submissions across category tabs. IssueHunt pairs reports with reward
  activity. GObugfree matches submitted reports to payouts. Inspectiv joins
  submissions with transaction history and pending payouts. CyberBay links
  reports to payments and issue metadata. Detail and comment support varies
  by platform. System › Preferences › Report preferences controls comment and write-up storage.
  Internal notes stay out of the database.

  Missing collections, repeated report pages and unexpectedly short listings
  are incomplete reads. These cannot mark older reports gone. An incomplete
  Inspectiv transaction feed preserves earlier payment data. The
  [account endpoint](api.md#account-and-sync-health) distinguishes these
  outcomes from the last complete read and the separate program poll.
- **Other platforms** (HackenProof, Immunefi, a company's own portal…) can be
  added as custom sources: a script of yours reads the platform and writes a
  JSON document, which HuntDeck polls (`HUNTDECK_SOURCES`;
  [custom sources](custom-sources.md)). How the script reads the
  platform, and whether its terms allow it, is up to you; HuntDeck only reads
  the document. To build a full client instead, see
  [adding a platform](adding-a-platform.md).
- **The public starter seed** holds only what each platform shows anyone
  without signing in (a signed-out seed: programs that are and always were
  public, with their scope, stats and history as HuntDeck collected them).
  It's offered so new installs don't start blank; whether reusing that data
  suits a platform's terms is yours to judge, like the polling itself.


## Session checks

Poll schedules control data sync. A sync can use an existing session or
perform a required platform check without requesting a new password. The
idle scheduler reads expiry metadata locally and uses known cookie or token
deadlines where available. Short-lived refreshable tokens keep their own
renewal windows. With no known deadline, an enabled platform gets one routine
idle check per 24 hours. This is not a forced daily password sign-in. A
rejected session can still be renewed on demand, and manual sign-in remains
available. A failed renewal does not start a tight retry loop.

## Personal report coverage

Normal polls read due personal reports and researcher stats before the
optional bulk statistics pass. The overall full-poll limit stays at 45
minutes. The statistics pass reserves one fifth of the remaining time,
capped at two minutes, for the rest of the poll. Completed batches persist.
A budget warning and the missing count identify unfinished work for the
next scheduled full poll.

Each adapter has an offline regression case in
`internal/platform/<platform>/report_pages_test.go`. A complete list can
still have a detail or payment warning. Only the list determines whether
a previously stored report is gone.

| Platform | What the reader checks |
|---|---|
| HackerOne | Report and earning collections, same-host next links, repeated pages and submission dates |
| Bugcrowd | Submissions, unique IDs and the total reported by the list |
| Intigriti | Submissions and payout dates, with the actual number received as the next offset |
| YesWeHack | Hunter and collaborator lists separately before combining shared reports |
| VulBox | Page numbers and totals for each category before combining duplicate reports across tabs |
| IssueHunt | Reports and reward activities, with separate totals and page sizes |
| GObugfree | IDs across report pages, including repeated full pages |
| Inspectiv | Submission counts, transaction pages and outstanding payment history |
| CyberBay | Supported list envelopes, report IDs, offsets and totals |

The account endpoint reports stored rows separately from a platform's
profile counters. Differences can arise from collaborators, historical
removals and manual reports. Compare a filtered list with the relevant
platform's own count before concluding that a report is missing.
