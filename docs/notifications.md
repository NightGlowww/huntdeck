# Notifications

System › Notifications can deliver changes to **Discord**, **Telegram**,
**Bark**, **ServerChan** or a **webhook**. Add as many channels as you like; each picks its events, which
programs count, and when it's sent.

- **Events:** new private invites, new programs, scope added or removed, programs
  reopened, bounties raised and platform problems (polls failing three times
  in a row, and when they work again) are on by default. Changes to the
  out-of-scope list, scope edits, programs paused or no longer listed,
  other bounty table changes, rules edits and program announcements
  (Bugcrowd) can be turned on. On your own reports, a bounty awarded, a
  new state and a program waiting on your reply are on for new channels;
  a new comment from the program or triage, a severity change and a new
  report found can be turned on (a report you muted never notifies, and the
  first time HuntDeck reads a platform's reports is their past, not news).
  New comments from supported platforms, including HackerOne, Bugcrowd and
  Intigriti, carry a count and the latest comment time. Deliveries exclude the
  comment body even if local text sync is enabled. Your own replies never trigger
  this event. Both comment notifications and bot filtering start disabled.
  A HackerOne report's state has HackerOne's own name: "New → Pending
  program review", and Triaged once HackerOne says so.
  "Skip automated comments" leaves out the ones a bot made on HackerOne: its
  own (`hackerone-agent`, which posts the preliminary reviews) and a
  program's whose username ends in `-bot` or `_bot`. Bugcrowd doesn't say
  which comments are automated, so they all count there. Programs that
  pause and reopen again and again (3+ times a week: Intigriti pauses at its
  report limit) aren't notified for each flip: a pause is sent once it has
  lasted a day, and the reopening after it.
- **Which programs:** platforms, paying or private only, a minimum top
  bounty, tags to include or exclude, and "only wildcards and new root
  domains" for new scope. Ignored programs never notify. News on your own
  reports follows only the platforms: the rest is about programs to hunt.
- **When:** after each poll (all of a poll's changes in one message, grouped
  by program), a daily digest at a time in your time zone, or both.
- **Delivery:** messages wait in the database and are retried with backoff
  (and after `Retry-After` when a service asks), so a restart or an outage
  doesn't lose or repeat them. A channel's address that's refused (wrong URL
  or token) is reported under Recent messages. "Send test" checks a channel,
  and the form's "Send a test" checks an address before you save it.
- **Preview:** a channel's form shows what it would have sent in the last
  week (messages, events, how many a day, and a few of them), and follows
  what you tick.
- **Links:** set HuntDeck's address (e.g. your tailnet name) and messages
  link to the program here; otherwise to the platform.

Setting up a channel:

- **Discord:** channel settings › Integrations › Webhooks › New Webhook ›
  Copy Webhook URL. Mentions are switched off, so a program named
  `@everyone` can't ping anyone.
- **Telegram:** message @BotFather, send `/newbot` and copy the token; send
  your new bot a message, and use your user ID (ask @userinfobot) as the chat
  ID, or a group's (negative) or `@channelname`.
- **Webhook:** any http(s) URL gets a JSON POST per message:

  ```json
  {"version": 1, "type": "poll", "sent_at": "2026-10-27T09:16:00Z",
   "events": [{"kind": "scope_added", "at": "…", "platform": "bugcrowd",
     "program": {"platform": "bugcrowd", "handle": "globex", "name": "Globex", "private": false,
       "bounty": true, "top_bounty": 15000, "currency": "USD", "hunt_score": 62, "tags": ["focus"],
       "url": "https://bugcrowd.com/globex", "huntdeck_url": "https://huntdeck.example/programs/bugcrowd/globex"},
     "assets": [{"identifier": "*.globex.example", "type": "wildcard", "in_scope": true, "bounty": true,
       "max_severity": "critical", "new_root": true}],
     "assets_total": 1}]}
  ```

  `type` is `poll`, `digest` or `test`; event kinds are `invite`, `launch`,
  `scope_added`, `scope_removed`, `scope_out`, `scope_changed`, `reopened`,
  `paused`, `removed`, `bounty_raised`, `rewards_changed`, `policy_changed`,
  `announcement`, `platform_problem`, `platform_recovered`, `report_state`,
  `report_bounty`, `report_waiting`, `report_comment`, `report_severity`, `report_new`, `report_quiet` and `test`, with `old`, `new`,
  `detail` and `change_id` where they apply. The `report_*` kinds carry
  `report` instead of `program`: `id`, `title`, `url` (on the platform),
  `state`, `platform_state` (the platform's name for it), `severity`, `program_name`, `program_handle`, `private`, a
  bounty's `amount` and `currency`, how many `new_comments` a
  `report_comment` is about (its `at` is when the last was made) and
  whether they're `automated`, and
  `huntdeck_url`. New fields may be added;
  existing ones keep their meaning. With a signing secret, each request
  carries `X-HuntDeck-Signature: sha256=<hex HMAC-SHA256 of the body>`.

Channel URLs and tokens are stored in the database (the same place as your
private program data) and are never shown again or logged.

## Scope withdrawals

New channels include **Scope removed**. For a channel already saved, select
it in System › Notifications and choose delivery after each poll for immediate
alerts. Existing event filters, ignored programs and digest settings still
apply. A change is detectable only after the platform supplies it.

A `scope_removed` event includes both deleted grants and entries explicitly
switched from in scope to out of scope. Its assets have `in_scope: false`,
`bounty: false` and `removed_at` (the recorded change time). Channels that
also subscribe to `scope_changed` keep the edit event for a side change.
A withdrawal, edit, exclusion change, pause, delisting or policy change
carries `revalidate_scope: true`. Review the program's **whole** saved
inventory with [scope validation](api.md#scope-validation). A webhook lists
at most 200 entries per event and `assets_total` covers the full count.
Delivery does not control external tasks.

## Bark (iOS push)

Install [Bark](https://apps.apple.com/app/bark-customed-notifications/id1403753865),
open it and copy the key from the push address it shows
(`https://api.day.app/<key>/…`). Paste that key into HuntDeck's Device key field;
leave Server blank for Bark's cloud, or give your own `bark-server`
(`https://bark.example.com`). HuntDeck sends a JSON POST to `{server}/push`
with `device_key`, a `HuntDeck` title and the message body; notifications land
in a group of their own, `HuntDeck` unless the channel sets another (the form's
**Group** field), so they don't mix with the rest of your phone. **Sound** picks
a Bark sound by name, and **Interruption level** chooses how loudly it arrives
(`active`, `timeSensitive`, or `passive` for a quiet banner); both are optional.
Messages go as plain text — Bark shows no markup — with a link's address in
brackets after its title, and the settings preview shows exactly that text.

## ServerChan (WeChat push)

Sign in at [sct.ftqq.com](https://sct.ftqq.com), bind WeChat, create a channel
and copy its **SendKey** (`SCT…`). HuntDeck POSTs `title` and `desp` (Markdown)
to `{server}/{SendKey}.send`, tagged `HuntDeck`; leave Server blank for
`https://sctapi.ftqq.com`.
Messages arrive from the Server酱 service account in WeChat, with links to
HuntDeck when Settings › Notifications has the address set.

Both kinds take the same events, filters, digest time and Test button as the
others; a message too long for one push is split the way Telegram's is.
