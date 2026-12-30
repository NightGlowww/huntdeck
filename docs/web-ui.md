# The web UI

| Page | Path | What it is for |
|---|---|---|
| Hunt board | `/` | program totals, paying share, the queue, recent changes and invites |
| Hunt queue | `/queue` | targets ranked by "can I start today, what is it worth"; the full section is below |
| Program library | `/programs` | every program, filterable by platform, status and bounty |
| Targets | `/targets` | every in-scope asset, one row per wildcard, domain, URL or CIDR |
| Scope check | `/match` | Look up the recorded scope for one host, IP or URL |
| Program changes | `/changes` | project, scope, policy and bounty updates |
| Disclosed reports | `/disclosed` | reports made public by a platform |
| Bounty payouts | `/paid` | platform payout records, including reports that remain undisclosed |
| Reports | `/reports` | your submissions, [Retest desk](#report-reviews) and **Analytics** at `/reports/analytics` |
| Standing | `/standing` | reputation, rank, submission limits and account verification across platforms |
| Project inbox | `/email` | program email addresses and incoming mail |
| System | `/system` | preferences, application security, notifications and logs |
| Integrations | `/integrations` | API, MCP and external tools |
| Stats | `/stats` | which platforms pay, how fast, and how crowded they are |
| Invites | `/invites` | private programs you have been invited to |
| Methodology | `/methodology` | how HuntScore and HuntQueue are computed, and what they are not |
| 1Password | `/1password` | [Connect platform logins](1password.md#connect-platform-logins) from one vault, review bindings, manage Environments, sync test credentials and check the Passkey extension |
| Sync & accounts | `/settings` | polling schedule, account connections, login sessions and 1Password |
| Notifications | `/settings/notifications` | where changes are sent, and what was sent |
| API | `/api` | every endpoint, with a filter box and a send button |
| Metrics | `/metrics` | Prometheus counters for this process, behind the login |

## Navigation

The board and queue stay at the top. On desktop, the three business
groups scroll between these shortcuts and the management links.
Each group can be folded. Visiting a page reveals its group. Leaving it
restores the saved choice.

| Area | Destinations |
|---|---|
| Projects & scope | Program library, Invites, Targets, Scope check, Program changes, Project inbox |
| Reports & performance | Reports (Report list, Retest desk, Analytics) and Standing |
| Platform data | Disclosed reports, Bounty payouts and Stats |
| Sync & accounts | Polling schedule, Account connections, Login sessions when available and 1Password |
| Integrations | Development interfaces (API, MCP) and Connected tools |
| System | Preferences (Appearance & time zone, Report preferences, Program scoring) and Access & operations (Application & security, Notifications, Logs) |

Program changes can involve private programs. A disclosed report and a
bounty payout have separate feeds because the award may be public while
the report remains private. Standing shows the current researcher's
reputation and account limits. Stats describes the platforms.

Use **⌘ K** or **Ctrl K** to find a page by name, group or path. The picker
also links to retests, analytics, mail activity, inbox setup and scoring
methodology. Navigate with the arrow keys and Enter, or close with Escape.
**/** searches programs and scope. **?** lists the available shortcuts.

A management label opens its page. The arrow next to it opens a shortcut
menu beside the sidebar. On phones, **Menu** opens the same destinations
in a drawer with inline groups. The bottom dock keeps the board, queue,
programs and reports in reach. On program pages, **Watch** and the link to the
platform stay visible. **More actions** groups disclosures, scope tools,
handoff history and the option to ignore the program on desktop and mobile.
Opening the menu leaves the selection and page URL unchanged. Escape closes
the expanded group first, then returns focus to **More actions**.

On lists, **Filters** shows the full choices and exclusions. **Show results**
or Escape closes the panel without clearing the filters. You can change
**Compact tables** in the column menu or appearance settings. This preference
applies to the browser, independently of text size and the columns you chose.

### Policy contents

On the **Policy** tab, the contents list follows the current heading below
the project tabs. On narrow screens, **Contents** shows the current heading
and opens the chapter list. Choosing a chapter closes the list. Escape
returns focus to **Contents**. Without JavaScript, the links stay in the page.

Following a section link, going back or moving forward within one document
keeps the loaded content and form state. Changing the path or query still
loads the requested page.

### Project inbox

Open **Projects & scope → Project inbox**. Choose **Deploy on Cloudflare**
for a new service or **Connect an existing HuntMail** for an existing URL
and API key. You can switch between the two forms before submitting.
**Mail activity** contains usage, domains and blocks. **Setup** contains
the connection and deployment forms.

At 1280 pixels and wider, the list starts at full width. Open a message
to read it beside the list. Close it with the close button or Escape to
return to the selected subject without losing filters. On a narrower
screen a message opens on its own page. Refresh is explicit.

## Report reviews

Open **Reports → Retest desk** to switch among pending reviews, reopened
reports, reports rejected again, completed retests and activity after closure. The counts follow
the current filters. Searching by rejection category or reason in the
default view also searches closed reports. An explicit status filter is
preserved.

A report shows the platform decision above the write-up. A formal reopening
requires a platform transition or an explicit request for more information.
Ordinary replies and assignments appear under **After closure** with a
low-confidence label. They do not create work. Current duplicates and spam
are excluded from automatic review. A later dated rejection puts a reopened
report in the repeat-rejection view. Previous explanations
remain labelled as historical if the report returns to review. Unknown
public state captions are preserved verbatim. A mirrored initial submission
appears once in the timeline.

Choose **Record progress or result** to enter a version, reference IDs,
time spent, a blocker or a result. **Confirm retest** adds a local work
record. Recording a review creates no external task. The history retains
each revision. Select **Retest time unknown** when backfilling an outcome
without a test date. The record date is always shown separately. An outdated
form is refused with HTTP 409.

The **Redacted evidence** downloads contain metadata and version changes.
**Clear stored write-ups** permanently removes current and past local text.
The authenticated report and CSV can contain private information.

## Settings

**Sync & accounts** opens the schedule. Choose **System** for preferences,
application security, notifications and logs. On a phone, tap the section
name for its related pages. Use **Menu** or **Quick navigation** to change
sections.

| Destination | URL | What you can change |
|---|---|---|
| Polling schedule | `/settings` | Review connection status, quick and full intervals, and the last sync. Choose **Edit** for details or **Sync now** for a one-time quick or full sync. |
| Account connections | `/settings?tab=accounts` | Search platforms and services and edit one connection at a time. Switching entries on this page preserves unsaved fields. |
| Login sessions | `/settings?tab=browser` | Open or check the login browser when available. **Browser settings** opens its configuration. |
| Preferences | `/settings?tab=display` | Theme, text size, table density and time zone. **Report preferences** (`?tab=reports`) controls follow-up timing, replies and local write-ups. **Program scoring** (`?tab=you`) selects the weighting preset. |
| Application & security | `/settings?tab=application` | Access protection, application language, login browser configuration, custom sources and diagnostics. |

**Needs attention** lists enabled platforms with a failed verification,
partial sync or failed sync. A successful quick sync does not clear a
problem with the last full sync. Waiting for verification, an interrupted
run and a previous successful listing remain distinct from a live connection.
Disabled platforms have their own filter.

Edit several rows together. **Unsaved** collects the edited platforms.
**Save schedule** applies all edits across filters. **Discard edits**
restores the saved values. A validation error reveals the affected row.
Compound intervals such as `1h30m` work. Without JavaScript the forms
are expanded from the start.

**Poll history** opens the recent runs. Its short strip shows up to twelve
runs, newest on the right. **Additional tools** contains optional features.

### Report states and program activity

HackerOne reports show their platform status in the list, detail view and
notifications. For filtering, Analytics and API grouping, Pending program review
counts as triaged, Triaged as accepted, Needs more info as new and Retesting
as resolved. **Passed triage** records when platform triage passed the report
to the program. The CSV column keeps its original key, `triaged`.

In Programs, Bugcrowd's **Valid reports** uses the acceptance date from
CrowdStream, including reports the program has yet to resolve. HackerOne
uses the resolution date. The API keeps separate accepted and resolved counts.

## Languages

The interface ships in English (the source language) and Chinese, and a
visitor can switch in the sidebar's footer; the choice is kept in a cookie,
and without one `HUNTDECK_LANGUAGE` decides (`auto`, the default, asks the
browser through `Accept-Language`).

Messages are keyed by their English source text (gettext-style), so a page
reads `{{T "Hunt board"}}` and the catalog `internal/i18n/catalog/zh.json`
maps that exact sentence to `总览`. A message a catalog doesn't have
falls back to the English, which is why pages can be translated one at a
time: a half-translated language still renders correctly. Template sets are
built once per language at startup (`loadTemplates`), and `render` picks the
set for the request's language — a page missing from a language's set falls
back to English.

Rules for a new string in a template: wrap it in `{{T "..."}}` (or `{{TF "..." args}}`
for a format string), use the English sentence as the key, and add the
Chinese to the catalog. Page titles in Go are translated only from the fixed
list in `pageTitleKeys` (`internal/web/lang.go`), so a title naming a program
keeps the program's name.

`plural n "one" "many"` picks a form and translates it, so a language
without plural forms (Chinese) keeps the same words in both catalog entries.
Relative times go through the catalog too (`"%dd ago"` / `"%d 天前"`,
`internal/web/timefmt.go`), which is why the dashboard says `3 天前`.

The scripts' words are a separate, small catalog (`internal/i18n/catalog/js/zh.json`),
served as `/i18n.js` for the visitor's language: `window.HD_I18N`, which
`static/i18n.js`'s `t("...", args)` reads (a file rather than an inline
script, since the page's CSP gives inline scripts no nonce). `TestScriptMessagesCovered`
fails when a script asks for a message the catalog lacks.

A long page written out in full — Methodology, whose prose is the page —
has one file per language instead of a message per sentence:
`templates/<page>.<lang>.html` (currently `methodology.zh.html`). The loader
picks it for that language and the English `templates/<page>.html` otherwise,
so anchors, classes and markup stay in step by copying the file.

Change sentences are built per request in `internal/web/changelang.go`
(`Scope added: x` / `范围新增：x`, `Status: open → paused` / `状态：在架 → 已暂停`),
so the change list, the dashboard's feed and the change page all read in the
page's language.

Everything the interface writes is translated: the pages, the scripts'
messages (a small catalog served as `/i18n.js`) and the sentences HuntDeck
stores when it scores (HuntScore's reasons read back in the page's language
from the shapes scoring writes). What stays English is the platforms' own
data: program names, policy text, weakness names. `make i18n` lists any
interface copy a template still writes in English.

Counts put the measure word in the sentence, not in the noun: the catalog
holds bare nouns (`program` → 项目, `invite` → 邀请) and the phrases that
count them add 个 ("%s 个%s" → 1,128 个项目). Sentences that use the noun
without a number ("没有匹配该搜索的%s。") then read naturally too. Change a
noun only together with the formats that count it, or both go wrong at once
("1,128 个个项目").

## The login page

With `HUNTDECK_PASSWORD` set, every page redirects to `/login` until the
visitor signs in; the API answers `401` instead. It is a page of its own
(`templates/login.html`, no sidebar or top bar), rendered by `renderLogin`.
Sessions are one signed cookie (`hd_session`, 30 days, `HttpOnly`, `Secure`
over TLS, `SameSite=Lax`) whose key is derived from the password, so changing
the password signs every browser out and nothing is stored server-side. One
address may try 8 wrong passwords per 10 minutes. Signing out clears the
cookie; `next` only ever redirects to a path on this site (`safeNext`).

| Page | What it shows |
|---|---|
| Hunt board | Headline counts, each with the last 7 days' new programs, invites, wildcards, domains and scope; the fresh attack surface: targets added in the last 7, 14 or 30 days, or new to you there (in scope when you got access to a private program, up to 3 per program with a link to the rest) with their score next to the program, and the bounty range and total paid their program gives, newest first or sorted by score or bounty (filter by type, several at once, bounty and platform, and leave out targets or programs by word; copy them); the week's scope diffs per program, with programs that keep flipping between paused and open muted; top picks by HuntScore with their bounty and scope size. Press **Columns** to show, hide or reorder the fresh targets' columns (the same picker as on Programs), and **Customize** to drag the boxes around, resize them by dragging their sides, bottom or corner (widths snap to a 12-column grid, heights to 20px steps; a box shorter than its content scrolls) or hide them; the layout is saved in your browser, separately for ultrawide screens |
| Invites | The private programs you're invited to, laid out like Programs with the same filters (no Visibility, every one is private) plus Invitation: not accepted yet, or accepted. Waiting invitations come first, then the latest invited or joined; one waiting is marked "pending" here and on Programs. Intigriti, HackerOne (with its website login) and Bugcrowd (logged in) say which you haven't accepted; on YesWeHack an invite shows once you can see the program. Their invitations have an **Accept** button (far right, here, on Programs and on the hunt board): HuntDeck accepts it on the platform with its signed-in session (signing in first if it has to), then refreshes just that program, its listing entry, scope and stats, in the background, and asks for its test credentials. Sync & accounts › Account connections can accept a platform's invitations as they come instead (**Accept invitations as they come**). The hunt board's Invites box lists the waiting ones and those joined in the last 30 days |
| Reports | Your own reports, read from connected platforms with the polls, at most once an hour (**Update all** checks the platforms of the reports in view now: each one's list is read, and only the reports that changed are read again), plus any you add by hand (**Add a report**: any platform, HackenProof included, or a program run by a company itself, with its payments). A synced report's **Edit** also takes payments the platform doesn't show, such as a make-it-right payment; syncs keep them, and the report shows them as added by you. A payment in another currency shows in US dollars, with what was paid beside it. Only what a list needs: title, program, state, severity (as submitted and as rated now), dates, who spoke last, the number of comments and the bounties; report replies and comments are synced by default for the report thread and `GET /api/v1/reports/{id}`, and submitted write-ups (`Description`, `Proof of concept`, `Impact`) are synced when enabled in System › Preferences › Report preferences (off by default, stored locally in SQLite only, never in seeds); internal notes are never stored. States are the same on every platform (new, triaged, accepted, resolved, won't fix, duplicate, informative, not applicable, out of scope, spam; the platform's own on hover). Tiles count the open ones, the ones **needing you** (the program asked you something) and the ones **gone quiet** (not decided yet and no word from the program for 14 days; System › Preferences › Report preferences changes how many), and this year's earnings per currency (never converted). Latest activity first by default. Laid out like Programs: a filter rail headed by a search and views (Needs you, Gone quiet, Awaiting bounty, Newest submitted, Biggest bounties), then filters with counts (status: open by default as on Programs, valid, duplicate, closed, paid; platform, state, severity and year submitted, several at once); **Save view** and **My views**; **Customize** to show, hide and reorder the columns (Triaged and Closed dates are there to add; the program's column stays first, as on every list); **CSV** downloads the list as filtered and sorted, with the columns shown. A report's page (`/reports/{id}`) has its timeline and synced replies (submitted, first response, triaged, bounties, retests and bonuses paid, closed, and platform/hunter replies), **Sync replies** to refresh a platform report on demand, its payments, for a duplicate what the platform shows of the original (its ID, severity, state and when it was submitted, so how many days behind yours came), and **Edit** to correct what the platform got wrong (a field you change stays yours until **Use the platform's values**), **Snooze** or **Mute** to put it out of mind, and a link to it on the platform. A report the platform no longer lists is marked gone, never deleted |
| Analytics | Under Reports: your numbers over all time, a month, 3 or 12 months, this year, last year or months you pick. Reports, acceptance (valid of decided) and duplicate rates, earnings, what a report earns (per report submitted, and per one that isn't a duplicate: what the range's reports have earned, whenever paid) and the pace; reports per month by outcome, earnings per month and in all (in US dollars: a payment in another currency counts at its award day's exchange rate, from the European Central Bank; with `HUNTDECK_EXCHANGE_RATES=false`, or before the rates are in, in the currency you earn most in, the others in the tiles), by severity (submitted as, rated now, valid, earned, average), duplicates against their originals (the original's severity lower, the same or higher than the one you submitted, None and N/A each apart, and how many days behind you were; in all, by platform and by the severity you submitted: HackerOne shows the original's severity, Bugcrowd's is the default priority of the original's bug type (or, where that varies, the priority triage set on yours as it marked it a duplicate), and a duplicate of your own report compares with that report; on Bugcrowd, what you submitted is the default priority of the VRT entry you chose where that's known, else your submitted severity), how triage treated the severities you submitted (kept, raised, lowered; a report closed as informative counts as lowered to None, whatever severity it still shows; one closed as not applicable, out of scope or spam is "not comparable (NA/OOS)", as those aren't ratings; the shares are of every decided report, so they add up to 100%; on Bugcrowd, what you submitted at is the default priority of the VRT entry you submitted, read from the report's revisions when triage changed it; it isn't known for an entry whose priority varies, unless you set **Submitted as** on its edit page), each platform's rates and your times to triage and to bounty, your times from submission (first response, triage, bounty, resolution) against the averages each program publishes, and your top programs. Reports count by when you submitted them, money by when it was awarded. **Customize** arranges its boxes as on the Hunt board (move, resize, hide; kept in this browser) |
| Project inbox | Your [HuntMail](https://github.com/mdpsec/huntmail) inbox (set up in Project inbox › Setup), newest first, 30, 50 or 100 to a page (Newer and Older, the page and the position in all the mail); it asks HuntMail only when you open it or press **Refresh**, never by itself: the program each address was made for (first, as on every list), or else a guess (lighter, its reason in the tooltip; "+2" when more than one): an address starting with a program's name or handle (`acme-…`, made by hand), else the sender's domain in a program's scope, else the sender's domain named as a program is (`acme.example` for a program called Acme); for mail a platform passes on from its own domain (HackerOne's `@wearehackerone.com` forwarder, Bugcrowd's `bugcrowdninja.com`, Intigriti's `intigriti.me`, YesWeHack's `yeswehack.ninja`), the sender's name as the start of one of that platform's programs' names ("Acme" for Acme Corp), or the real sender's domain when the relay names it in the subject, as Bugcrowd's does (`[Relayed on behalf of …@acme.example to …]`), in the scope of one of that platform's programs or named as one is; never by a common word such as test or news, nor for the platforms' own mail or free mail, the address, the sender (✓ when DKIM or DMARC passed), the subject, the likeliest one-time code with a copy button (without one, the link the mail is about: verify, password reset, magic sign-in link or invitation, picked by the text beside it or its address, to open or copy), and when it came. On a wide screen (1280px and up) a message opens beside the list, which stays where it was (the address moves under the sender when the list has less room) (the address keeps it, `?open=`; j and k move through the list and o opens one); narrower, it opens on its own page. Search by subject, sender or address (the address mail arrived at as well as its To header, with HuntMail 1.5 or later: mail forwarded in keeps its old To), or keep to one program, one of HuntMail's domains or one address. With a HuntMail that tells newsletters apart (one that counts them in its stats), newsletters are left out: **Mail**, **Newsletters** and **All** above the search field switch between the rest, just them and everything, with how many of each HuntMail holds (in All a newsletter is marked as one). HuntMail decides what's a newsletter: list headers, no code or link to act on, and a subject that isn't account mail. A message shows who it's from and to (with its program or the guess, and the sender checks) first, then the link it's about, its codes, its plain text, its links (folded away; opened, the content and action links, with the sender's own (social, legal, unsubscribe, app stores, logos, as HuntMail tells them) folded under one line; each with the text the sender wrote beside the real address, one line each, to copy or open: opening one is a click and can use up a one-time link) and its attachments (downloads only); **Block** beside the view buttons blocks its sender or address (see HuntMail). Mail is shown as text, never as HTML: **Open full view** opens HuntMail's own locked-down rendering in a new tab, through a link that expires (**With images** loads remote images, which tells the sender it was opened). Without HuntMail set up, the page says how |
| HuntMail | In Project inbox, **Mail activity** shows delivery counts and blocks. How much mail it holds and how long it keeps it (and how much of it is newsletters, opening them in the inbox), today's, how full it is against its cap, how much it hasn't looked through for codes yet (big mail waits until it's opened, or for HuntMail's minute run when `CRON_PARSE_DEFERRED` is on), mail it couldn't store (anything but 0 means mail was lost), how much its blocks turned away, and its version with an update when HuntDeck has a newer one; emails per day over the last 30 days; and mail by domain over 30 days, each opening the inbox for that domain. **Top senders** (HuntMail 1.6 or later): the sites that sent the most mail in the last 7 days (a From domain's last two labels, or three under a country's second level), with how much of it was newsletters and its size, each opening the inbox searched for it; **Block newsletters** on a row (asking first) blocks that site's newsletters and comes back to the table; a row a block already covers says so (newsletters or all mail) with **Unblock** beside it, and one that sent no newsletters says that. HuntMail reads every message in the window for it, so the page asks once as it opens. **Blocks**, below them: HuntMail's blocks, which it keeps and applies: mail they match is turned away as it arrives (the sender gets a bounce, nothing is stored), and mail it already has stays. Block mail from a domain (and its subdomains, by the From header: only its newsletters, letting account mail with codes and links through, or all of it), to one address, or to addresses starting with something (a program's `<prefix>-`); HuntMail checks each and says why when it won't keep one. Each lists how much it turned away and when it last did, switches between newsletters and all mail, and can be unblocked. A message's **Block** menu (beside its view buttons) offers the same for its sender's domain (and its root domain), its address and, for a program's address, all of that program's addresses, each asking first. Needs HuntMail 1.3 or later (sorting a message's links needs 1.4: older ones show every link as content). **Setup**: HuntMail's address, key and domains (with whether HuntMail answers, its version and how much mail it holds), saved encrypted in application settings; and setting it up: HuntDeck puts HuntMail on your Cloudflare account with an API token you give it for that run, making its database, Worker, key and the domain's catch-all, and follows each step on the page; run it again to add a domain or update HuntMail, keeping its settings and key |
| Programs | Built for HackerOne's numbers, with the other platforms filling in what they share. Opens best to hunt first, by HuntScore. A filter rail headed by a name search (a word starting with `-` leaves out names containing it, as does the Exclude field below it) and views (Best to hunt, Fresh scope, Big bounties, Quiet programs, Fast response, New launches), then filters with counts (platform, bounty or VDP, top bounty (or an amount of your own; views keep it, as Quiet programs paying 5k or more), wildcards, apps, APIs, test credentials, new scope in 7/30 days, launched in 90 days, back open, no requirements, status, visibility, ignored, tags); columns for HuntScore (a bar and the number, as on the hunt board; its parts on hover), bounty range, total paid (HackerOne and Intigriti, and a marked estimate for Bugcrowd), average bounty, paid in 90 days (also estimated for Bugcrowd, from CrowdStream, and worked out from Intigriti's saved totals), paid, reports received (HackerOne; worked out for YesWeHack and Intigriti from their saved report totals) and valid reports in 90 days, response time, in-scope assets (the breakdown on hover), new scope in 30 days and notes: requirements and test credentials (**Customize**, top right, shows, hides and reorders them by dragging; the program's column stays first). Paid, reports received and valid reports show their last 90 days, under one "Last 90 days" heading (a dash where a platform has no like-for-like number), as a stock-site style chart instead of the number (the number is in its tooltip), green when it went up and red when it went down. **CSV** downloads the list as filtered and sorted, every page, with the columns the table shows |
| Programs added by hand | **Add program** on Programs: programs that aren't on a supported platform, such as ones companies run themselves, added by hand: **Add program** on Programs opens a form for the name, the program's page, paying or VDP and its bounty range, invite-only, status, scope (one asset per line, in and out: domains, wildcards, URLs, IPs, CIDR ranges) and rules or notes in Markdown. They show under the platform "Independent" everywhere a platform's programs do: Programs, the program page (**Edit** there), Targets and its exports, the scope check, Changes and the API. Saving records what you added, removed or edited on the program's Changes tab; there's no feed, so HuntDeck only knows what you enter: it never fetches the program's page, polls nothing for them, sends no notifications for your edits and gives them no HuntScore (they sort last by it). Removing one keeps its history under Status › Removed. They stay out of seeds unless you tick "Include in seeds" (and never when invite-only) |
| Methodology | Where each Programs column comes from on each platform, what is estimated (marked ≈), the limits, and how HuntScore is scored |
| Program | Overview shows headline numbers. Other tabs put them under **Program metrics**. Each tab retains the same indicators as on the Programs list (HuntScore, bounty, total paid, paid / received / resolved in 90 days with charts, response, assets in scope), Copy targets (wildcards, domains or all in scope), "Burp scope", "ZAP context" and "Caido scope" downloads (in-scope targets included, out-of-scope ones excluded; load in Burp under Settings › Project › Scope, ZAP's File › Import Context, or start Caido with `caido-cli --config huntdeck-<platform>-<handle>-caido.json`, a Caido configuration file holding the scope as a preset of host globs, since Caido's Scope page can't import files yet; the menu lists what Caido's file leaves out: apps, hardware, out-of-scope paths and IP ranges a host glob can't express), tags and Ignore (ignored programs are left out of lists, target exports, HuntScore picks and best targets; the scope check still shows them). **Overview**: why its HuntScore is what it is, the public stats the headline doesn't show, the newest assets in scope, the latest disclosed reports, recent changes, the bounty table (by severity with average bounty and share of reports, and by asset), **Before you test** (requirements, rate limits, the header or User-Agent to send, the platform email, test credentials, some read from the policy text), program facts with your own numbers, and **Your reports** when you have some there (open, valid, duplicates, earned, your times against the program's, the newest five, linking to the rest in Reports). **Scope**: in scope, out of scope or removed, by asset type, with a filter, when each asset was added (HackerOne's own date; Bugcrowd, Intigriti and YesWeHack dates rebuilt from their scope version history, "≤" when the history only shows it was there by then; otherwise when HuntDeck saw it appear) and new ones flagged, optionally newest first. **Credentials** (when the program hands out test credentials and HuntDeck can read the platform's: HackerOne with its website login, Bugcrowd logged in): each entry (a scope entry on HackerOne, the whole program on Bugcrowd) with where it stands (yours, sets left, asked and waiting, needs you, none left), the values of the sets you hold with copy buttons, the program's notes and question, and what HuntDeck last did about it; with HuntMail, the mail the program sent since HuntDeck asked (to the aliases it answered with, or naming the program, as programs don't always use the aliases): an activation link, or the credentials, the entry then marked "mail came"; opening it asks the platform nothing, **Check now** reads them and asks for them where they can be had (claims a set, answers a question that asks only who you are, requests one). Never cached, and absent in a read-only copy. **Policy**: the program's texts (introduction, policy, scope notes, excluded findings, severity, FAQ, reward notes) with a contents list. **Stats**: per month for a year from HackerOne Hacktivity or Bugcrowd CrowdStream (resolved or accepted, submitted, bounties, median days to resolve), the platform's own numbers over every day HuntDeck has saved them, and disclosed reports (title linking to the report, severity, weakness, bounty, votes, reporter) with a severity breakdown and the most common weaknesses. **Changes**: the program's change history. **Email** (with HuntMail set up): **New address** makes one for the program on one of your HuntMail domains, `<prefix>-<unix time>-<5 random letters>@domain` (the random part keeps other senders out), with an optional note on what it's for (an admin account, a second user); the program's prefix is its name in letters and digits, numbered if another program has it, so everything sent to `<prefix>-…` is the program's, also addresses you make by hand that way. Its addresses list with a copy button, and its latest mail below them, without newsletters unless you switch to **Newsletters** or **All**, as on the Email page. **Forget** takes an address off the list; its mail stays in HuntMail. **Notes**: your own notes on the program (endpoints, ideas, credentials to try, what you've tested), saved as you type in your browser only, never sent to HuntDeck; programs with notes get a ✎ wherever they're listed, Programs' **Has notes** keeps to them, and **Export all notes** / **Import** move them as a JSON file (an imported note replaces yours only if it's newer). Press **n** on a program for its notes |
| Stats | Compare programs by public stats: bounties paid and reports received in the last 90 days, reports received in 90 days (all of them, duplicates included) charted by day and, once there are three months of snapshots, by month; YesWeHack reports per calendar month; reports accepted per month (Bugcrowd CrowdStream), reports resolved per month and valid reports submitted per month over the last year (HackerOne Hacktivity, Bugcrowd CrowdStream) as small bars, paid per report, average and top bounty, the share answered on time, last resolved report **All · Public · Private** beside the title counts every program, only public ones, or only the private ones you were invited to (`?visibility=`, also on the API's `/api/v1/stats/platforms`); a program counts as it is now. |
| Disclosed reports | Every disclosed report across your programs, newest first (or by bounty or votes), with a filter rail like the Programs page's (severity, weakness, date, bounty, each with its count) and a search by title or program; a row opens the report; `/api/v1/disclosed` takes the same filters |
| Bounty payouts | Every bounty HackerOne Hacktivity and Bugcrowd CrowdStream show (on Bugcrowd: the last six months, and older reports that were disclosed), one report at a time, disclosed or not, in the Disclosed page's columns: newest first, biggest first, or took longest first. Each row has the program, the hunter, the severity (Bugcrowd's priorities named as HackerOne's severities: P1 critical, P2 high, P3 medium, P4 low, P5 none), the amount ("—" where HackerOne shows a bounty was paid but the program hides how much; those count in the list, not the total), the days from submission to being paid (Took), and the date; the header has the total paid. An undisclosed HackerOne report is dated by its latest activity on Hacktivity: a bounty awarded, or its resolution, which it was paid on or before (a program can close a report years after paying it), so its Took is shown as "≤", the most it took; took longest first lists known payment dates before those. Bugcrowd's date is the day it was accepted. A disclosed HackerOne report is dated by its first bounty awarded, from its timeline, which HuntDeck reads once per report (the first polls after an upgrade catch up over a few hours); until then, or where the timeline shows neither, by its disclosure, with Took "—": when it was paid isn't known. A disclosed report has its title and opens the report; one that isn't has no page of its own, so its "Not disclosed" opens where the platform lists the program's paid reports (its Hacktivity on HackerOne, its CrowdStream on Bugcrowd). The filter rail narrows it by date paid, bounty, platform, public or private programs and disclosed only, with a search by program, hunter or title; `/api/v1/paid` takes the same filters. Intigriti and YesWeHack publish only totals, so their programs aren't in it |
| Targets | Every wildcard/domain/URL/IP/CIDR across programs, newest first, plus root domains of web targets for recon (`kind=roots`; a root is often not in scope itself), with each target's bounty range (sortable, highest first), a filter rail like the Programs page's (kind, scope, platform, "added in the last 7/30/90/365 days", bounty, each with its count) and a `.txt` download; "Best new targets" ranks targets added in the last 90 days by asset score (see HuntScore), its reasons in the tooltip; the API takes `added=7d` or `added=YYYY-MM-DD` too |
| Program changes | With a filter rail (period, kind, platform, with counts; program changes split into new, removed, paused or closed, opened or resumed, bounty, visibility and renames) and sorted by date, program name or platform: new programs, removed programs, scope added/removed/edited, and edits to programs' rules: the policy (all four platforms), reward notes and exclusions (HackerOne), the brief's in-scope notes, out of scope, severity and FAQ (Intigriti, logged in) and the bounty table (HackerOne, Bugcrowd, YesWeHack), each with a diff page that marks the changed words or the changed amounts. **Feed** gives the list as filtered as an Atom feed for feed readers (`/changes.atom`, the newest 50); each program has its own too (`/programs/<platform>/<handle>/changes.atom`, linked from its Changes tab) |
| Scope check | Paste a host or URL and see which programs cover it, in or out of scope, and which used to (scope programs removed, and programs that have gone, with when). A wildcard covers subdomains, not the domain itself, so the check also lists what's under the host: wildcards on it (`*.example.com` for `example.com`) and its listed subdomains, with a link to them all on Targets. Part of a name works too: when nothing is the host or under it, the check lists scope that contains the text (`canva-apps` finds `*.canva-apps.cn` and `*.canva-apps.com`), and the top search bar goes there when no program's name has the text. `/api/v1/match` returns these as `matches`, `past`, `under` and `mentioning`. For a whole list (recon output), POST it one per line to `/api/v1/match` (JSON verdicts: in, out or none, with the programs; `format=txt` for just the in-scope ones, up to 20,000 lines) or pipe it into `huntdeck match -` |
| Notifications | Discord, Telegram, Bark, ServerChan and webhook channels, a row each with what it sends and when, its Test button and last message; examples of real messages from the last week; recent messages and errors. A channel's form groups its events (opportunities, watching, HuntDeck), sends a test before saving, and previews what it would have sent in the last week as you tick — as cards for Discord, Telegram and webhooks, and as the message's own text for Bark and ServerChan (see Notifications below) |
| Settings | [Sync & accounts and System](#settings) group sync schedules, account connections, login sessions, preferences and access controls. |
| API | Every endpoint, by group, with its parameters, a copyable curl example and a sample response; a GET can be edited and sent from the page to see this HuntDeck's answer. The OpenAPI 3.1 description downloads from there (`/api/v1/openapi.json`) for Postman, Insomnia, Bruno or a client generator |

**Watch** on a program's page adds it to your watchlist, kept in your browser (no account needed): **Your watchlist** at the top of the Programs and Changes filters then shows only those programs, and the Changes feed can follow them. Changes newer than your last visit (half an hour without a page view ends one) get a bar down their left edge, and Changes says how many there are.

**Save view** on the Hunt board, Programs, Targets and Reports keeps the page's filters, sort and (on the hunt board and Programs) columns under a name, in your browser too; **My views**, beside it, loads, renames or deletes that page's views, and **Export views** / **Import views** move them as a JSON file (an imported view replaces one of the same name only if it's newer). A view saved before a filter went away loads without it.

Keyboard: **/** searches, **j** and **k** move through a list's rows, **Enter** or **o** opens one (Shift: in a new tab), **x** ticks its checkbox, and **g** then a letter goes to a page (**g p** Programs, **g c** Changes, …), **n** opens a program's notes, **v** your saved views. **?** lists them all.

The search bar at the top of every page (press `/`) checks scope when you paste a host, IP or URL. Anything else searches program names and scope: the Programs list when a program's name has it (saying how many scope rules mention it too, with a link), otherwise the scope check, which lists the scope that mentions it (`canva-apps` finds `*.canva-apps.cn`).

### Theme and appearance

Open **Theme** in the top bar or **System › Preferences › Appearance &
time zone**. Select system, light or dark mode. The mode applies to all
six palettes, including the sign-in page.

| Palette | Colors |
|---|---|
| Blue White (default) | Cobalt and porcelain white |
| Midnight | Graphite and sea glass |
| Nord | Slate and frost blue |
| Graphite | Neutral greys with semantic status colors |
| Tech Blue | Dark indigo and cyan |
| Amber | Warm paper, umber and copper |

Hover over a palette with a mouse for a temporary preview. Moving away
restores your saved choice. Click, tap or use the radio controls to apply
a palette. The browser retains the selection across pages and reloads.

Use the arrow by the HuntDeck logo to fold the sidebar to icons. The browser
remembers the choice. At 701–1100 pixels the rail fits icons only. On phones,
the menu opens the full directory.


## After an action: the flash

Pages that change something answer with a redirect and a flash line at the
top of the page that follows: \`flashMessages\` and \`flashErrors\` in
\`internal/web/server.go\` map a short key to its sentence, and the redirect
carries it (\`?msg=program-ignored\`, \`?err=poll-running\`). The layout renders
both through \`T\`, so they read in the page's language: add the English
sentence to the catalog when adding a key.

```go
http.Redirect(w, r, programPath(p)+"?msg=program-ignored", http.StatusSeeOther)
```

That is how ignoring a program, saving tags, exporting the demo seed or
starting a poll say what happened. The selection bar's bulk actions use the
same pattern: they append \`msg=\` to the page they return to.

## The hunt queue (`/queue`)

The queue shows up to fifty results per page. The header switches between
**One per program** and **All targets**. Platform, filter options and status
are grouped in the list toolbar. **Ranking overview** contains the coverage
and score definitions.

**Check access record** compares a single item on the current page with a
browser HTTP archive (HAR, up to 16 MiB). The browser reads the file locally.
For domains it matches the exact host on the default HTTP or HTTPS port.
For URLs it matches the complete normalized address, including the query
and excluding the fragment. Apps, wildcards and address ranges have no
single web address to match.

The latest matching request shows its time, protocol and HTTP status.
An HTTP refusal and a missing response have separate labels. Cached results,
invalid times and conflicting observations cannot replace an earlier entry.
An archive documents a past response only. It cannot establish current
network access, a successful login, or the authenticity of the recording.

Saving is optional. This tab retains only the time, protocol, status and
selected network label under a per-program, per-item identifier. Choose
the HAR badge to review or remove the summary. Signing out clears these
records in the current tab. No file or observation is sent to HuntDeck.
Rankings, filters, handoffs and the API's nullable `egress_verified` field
remain independent of the browser's records. Read-only copies and pages
without JavaScript retain the unverified label.

**Score details** expands a separate row across the full table. Wide screens
use two columns and narrow screens stack the values. Each entry retains its
inputs, effects, evidence flags and sample counts. Press Escape on the focused
button to collapse its row. Without JavaScript the native disclosure below the
record has the same information. The page scrolls as a single document.

| Filter | Meaning |
| --- | --- |
| Platform / selected program | one platform or an exact `platform/handle` |
| Paying programs | preserve the program-level bounty filter |
| Bounty-eligible targets | require current target-level reward eligibility |
| Metadata match | matches the criteria in stored platform information. Network access is unverified |
| ARTEX criteria | matches the ARTEX metadata rules. Account availability and access remain unverified |
| Added in 7 days | recent recorded target access/addition |
| One per program | each program's best matching target, before pagination |
| Already / not handed over | current scanner handoff state |
| Clear filters | remove all selected filters |

Click a target to open its exact current scope entry, retaining a return link to
the filtered queue. **Handoff preview** sits beside **Score details** at the
end of an eligible row. It opens the selected program and target for review.
Opening the preview creates no tasks. Submission cannot silently become a global batch.

The program header shows a single Signal notice when a submission may use a
trial report. It distinguishes a missing past-year score from one below the
minimum, including a minimum of zero. Closed, paused and removed programs
show their status in its place. **Test requirements** precedes the scope
tools and links to **Before you test** or the applicable policy. It includes
recorded restrictions, deterministic testability findings (`auth_testing_banned`, AI-agent bans, temporary bounty pauses, phone/OTP, manual coupon/credential requests, self-signup and sandbox/API availability) and explicit unknowns. On `/queue`, HuntQueue (v8) renders compact status pills for each blocker and positive signal (`AI banned`, `Paused cap`, `Phone / OTP`, `Coupon / req`, `Paid plan`, `CAPTCHA / bot`, `Static / blog`, `Staging / testnet` / Staging only, `WS only`, `Paid in 90d`, `Private net`, `3rd-party listing`, `2+ creds held`, `Self-signup + API`, `Self-signup`, `New root`, `Regional shard`, `Under wildcard`, `Mature giant`, `High dup rate`, `Fits your profile`, and `You: 0/N` for 0 valid history), and disables automated handoff when policy forbids automation or AI agents. On Scope, typing updates copy/download
immediately; Enter searches the complete list. Text exports include all matches,
independently of the HTML row limit, and copying restores its label/icons on success,
failure and timeout.

**Ranking overview** shows whether history is unavailable, empty, missing
comparable snapshots, still under observation or ready for comparison. Expand
it to see how many days have both snapshots, how many 90-day windows have
completed and when the next one ends in your configured time zone. Only
same-day snapshots from the same scoring run that match the current models
and preset qualify. Legacy, unpaired and incompatible days are listed separately.
Completed windows allow historical comparisons. They cannot establish that
the ranking increases earnings because outcome feeds have incomplete coverage.
Last-build coverage shows every candidate evaluated, programs retained, the
score floor and capacity truncation.

The queue opens in a program-diverse shortlist, one highest-priority target per
program, so a large program cannot fill the first screen. Use **查看全部目标**
or `?one=0` when reviewing the complete retained target stream.

Current eligibility is rechecked on reads: ignored, unavailable, paused or removed
scope cannot linger in recommendations until the next rebuild. The blocked list
explains known blockers among saved rows; it does not certify every personal
requirement or enumerate all programs outside the candidate universe.

## HuntScore

HuntScore (0–100) is HuntDeck's estimate of how worth hunting a program is right
now, worked out from the data it already stores, after every poll. It has four parts:

| Part | What raises it |
|---|---|
| Fresh | Assets with known dates in the last 90 days (wildcards and first recorded root-domain appearances count most, bounty-eligible more than not, halving every 14 days), a recent invite, launch or reopening, a raised bounty table |
| Competition | Few reports for the size of the scope compared with the platform's other programs, invite-only programs (a strong boost), programs that are new |
| Payout | Top bounty, bounties paid in 90 days and average bounty, compared within the same platform and currency |
| Response | Response efficiency, time to first response and time to validate |

Programs are compared only within the same platform; monetary metrics also require the same currency.
Public statistics older than 7 days and report-history estimates older than 14 days are excluded
from dynamic scoring. Missing/future timestamps and invalid values are not current evidence.
Static published reward tables remain separate; confidence describes input quality, not success probability. A part the platform gives nothing for scores a neutral 45
and lowers the confidence shown; programs without bounties are scaled down.
Ignored, paused, closed, pending-invite, unavailable-scope and `auth_testing_banned` (non-source/non-smart-contract) programs keep explainable gates and are not picked. A program's
requirements (Signal, ID check, residence) are shown but don't change its
score or picks. Set the weights under System › Preferences › Program scoring.
Balanced, New surface, Big payouts or Low competition. Your own reports aren't
used. Fresh only counts assets with a known date: one only known to have been
there by some date ("≤") may be much older.

Targets get an **asset score** too (shown as "Target score"), for "Best new targets" on the Targets page
and `sort=best` in the API: in-scope targets added in the last 90 days on
programs you can hunt, scored by how new they are (halving about monthly),
what they're worth (wildcards first; bounty eligibility, severity, a root
domain new to the program), whether other programs list the same target, and
their program's competition, payout and response.
## 1Password hub (`/1password`) & workflows in Settings, Notifications & Programs

Open **Sync & accounts › 1Password** for the hub at `/1password`. The account
connection form still links to the same hub. See [docs/1password.md](1password.md)
for architecture, the 4-step Service Account wizard, and security guarantees.

On `/1password`:

- **Status strip & Passkey extension card**: Provider, vault, Environment,
  binding health counts, and Chrome 1Password extension status (`on/off`),
  linking to **System › Application & security › Login browser** and **Sync & accounts ›
  Login sessions**.
- **Unified secret inventory matrix**: Every platform, integration group, and
  notification channel secret source (`op://` reference, Environment fallback,
  or local encrypted SQLite) in one view.
- **Verify all bindings**: Checks every `op://` reference across platforms,
  integrations, and notification channels in one batched call and shows
  per-reference pass/fail status without exposing secret values.
- **Auto-discover & bind**: Scans a vault for items matching HuntDeck
  platforms and integration groups, lets you review proposed bindings, and
  saves selected `op://` references atomically.
- **Move to 1Password**: Copies locally saved secrets into the selected
  writable vault (with inline confirmation), verifies each new `op://`
  reference resolves, and atomically replaces the local values.
- **Environment preview & export**: Shows masked (`reveal=false`) secret names
  and concealment flags from `HUNTDECK_1PASSWORD_ENVIRONMENT` and exports
  eligible fields when requested.
- **Sync held test credentials**: Batch-upserts held program test credentials
  from SQLite into the configured test credentials vault.

In Settings, Notifications, and Programs:

- **Bind from 1Password (with manual field mapping)**: Available on all nine
  platforms, integration cards (`HuntMail`, `Network`, `POJIA`, `Scan handoff`,
  `Decision model`), `/llm`, and notification channel forms. Choose any vault
  and item, tweak per-field mappings (pre-filled with auto-suggestions), and
  apply immutable UUID `op://` references.
- **Save program test credentials**: On a program's **Credentials** tab, held
  sets with values show **Save to 1Password** (plus an optional vault picker)
  to idempotently upsert a Login item without echoing secrets.
- **Browser extension badge**: **Sync & accounts › Login sessions** displays an
  `1Password extension: on/off` badge linked directly to **System ›
  Application & security › Login browser** for Passkey/WebAuthn sign-ins.

## Selecting rows, copying and bulk actions

The Programs, Targets and Disclosed lists (and the hunt board's targets) have a
tick column and a select-all box in the header. Ticking anything raises a
selection bar that stays at the bottom of the screen while the list scrolls:
it counts what's ticked ("已选 3 项" in Chinese, "3 selected" in English),
copies the ticked values as plain text, one per line — `platform/handle` for
programs, the identifier for targets, the report URL for disclosed reports —
and, on the Programs list, ignores them in one go. Selection is per page: a
filter, sort or page change starts a new page and an empty selection.

On a touch screen, press and hold a row (about half a second) to tick it: the
box alone is a small target. Moving the finger cancels it (that's a scroll),
and the tap that ends the hold doesn't open the row. The selection bar's
buttons work the same as with a mouse.

## Feedback and keyboard

Copying says so on the button ("Copied" / "已复制"), and a download (CSV,
Atom feed, targets as text) shows a short "Download started" line at the
bottom of the screen; both are announced to screen readers (role="status").
The default hunt board starts with totals, followed by the queue when it has
rows. **Paying share** counts open programs that offer bounties divided by
all open programs. Paused and closed programs do not enter either count.
The ring disappears when no programs are open.

On screens wider than 1300 px, **Customize** lets you move, resize or hide
the queue just like the other panels. Older saved layouts keep their
existing panel order, sizes and hidden panels. A queue read error stays
visible even if you have hidden the queue.

The layout editor on the hunt board announces entering and leaving, confirms
resetting the layout, and keeps the keyboard on the box handles: the arrow
keys move a box, Shift with the arrow keys resizes it, Esc leaves the editor.
`?` lists every keyboard shortcut; `/` focuses the search; `g` then a letter
opens a page.

**Phone width is part of the check.** The audit captures 390 px as well as
1400 px by default: at that width the tables become stacked cards (each row
carries its own labels) rather than a squeezed grid, which is a layout nobody
sees on a laptop. Checked 2026-11-19 on the board, queue, a program page and
Settings: the sidebar becomes a Menu button, the queue list and the program
header stack, and Settings' platform table turns into one labelled block per
platform.

**Alignment is measured, not eyeballed.** `scripts/layout-audit.mjs` walks every
page at two widths and reports sibling boxes that sit side by side, have the same
height and yet do not share a top: the class of bug where two chips are a few
pixels apart because one is an inline-block and the other a flex item, with no
differing property to point at. It found the board's kind chip and amount 5px
apart (offsetTop 75 against 70, identical computed styles); after the row became
a flex line both measure 70. Run it after touching a table or a chip row:

```sh
HD_PASSWORD='…' node scripts/layout-audit.mjs --base https://huntdeck.example --sizes 390,1400
```

## Three structural traps, with the measurement that found each

None of these is a property you can fix; each is a consequence of where an
element sits. They are written down because every one of them cost more than one
round to find.

**A sticky element pins to the nearest scroll container.** `.panel` has
`overflow: hidden` for its rounded corners, so a sticky `thead` inside a panel
pinned to the *panel*, not the window: the heading floated across the rows as the
page scrolled (measured: `thTop` 299 px after a 600 px scroll, where the table's
own header had moved to 93.8 px). There is no sticky table heading in the app;
the two ways out — remove the panel's `overflow`, or stop making the heading
sticky — were weighed and the second taken.

**Two inline-blocks on one line need not share a top.** The board's kind chip and
its bounty amount had identical computed styles (11 px, line-height 18 px, no
margins, no transform) and sat 5 px apart: `offsetTop` 75 against 70 in the same
line box. Nothing in the CSS is wrong, so nothing in the CSS can be edited to
fix it; making the row a flex line centres both by definition (measured after:
70 and 70). `scripts/layout-audit.mjs` reports this class: siblings of equal
height, side by side, without a shared top.

**A responsive rule can be dead because of file order.** `10-responsive.css`
loads before `12-board.css`; a media-query rule in the former for a selector the
latter also declares unconditionally never applies. That is how the phone layout
kept `white-space: nowrap` for weeks while the CSS said otherwise (measured:
`matchMedia` true, `whiteSpace` still `nowrap`).
`TestResponsiveRulesAreNotOverridden` fails on it now.

