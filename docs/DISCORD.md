# Discord — CrabbyFiles

Blueprint for the official CrabbyFiles Discord server:
<https://discord.gg/wnRcmRS4hj>

This document is the source of truth for the server structure. Copy the
channel topics, pinned texts, and templates below verbatim into Discord;
edit this file first when the server changes, so the two never drift.
Platform directory: [`docs/COMMUNITY.md`](COMMUNITY.md). Voice and
approved claims: [`docs/MARKETING.md`](MARKETING.md).

**Tagline:** One file explorer. Every OS.

## Channel list (exact)

The server has exactly these eight public channels, in this order. Do
not add more until one of these is demonstrably overloaded — a small
pre-release community reads better in a few active channels than in
many empty ones.

| # | Channel | Type | Purpose |
|---|---|---|---|
| 1 | `#welcome` | Text, read-only | Pinned intro, download + GitHub links, rules |
| 2 | `#announcements` | Announcement (or read-only text) | Releases and major news only |
| 3 | `#general` | Text | Chat, questions that are not support, introductions |
| 4 | `#support` | Forum preferred, else text | Setup help and "is this a bug?" |
| 5 | `#bug-reports` | Forum preferred, else text | Reproducible bugs, using the template |
| 6 | `#feature-requests` | Forum preferred, else text | Ideas, voted on with reactions |
| 7 | `#showcase` | Text | Screenshots, setups, themes, workflows |
| 8 | `#dev-log` | Text, maintainer-posted | Build-in-public updates (see cadence below) |

Optional category grouping (cosmetic only, same eight channels):

- **Start here:** `#welcome`, `#announcements`
- **Community:** `#general`, `#showcase`
- **Help & feedback:** `#support`, `#bug-reports`, `#feature-requests`
- **Building:** `#dev-log`

Forum channels (`#support`, `#bug-reports`, `#feature-requests`) need
Community mode enabled on the server (Server Settings → Enable
Community). If Community mode is not enabled yet, create them as text
channels and use threads, then convert later — the topics and templates
below work either way. `#announcements` as a true Announcement channel
also needs Community mode; until then, a read-only text channel is fine.

## Channel topics (copy verbatim)

Discord topics appear at the top of each channel. Keep them as written:

- `#welcome` — `Downloads: https://github.com/crabbyfiles/crabbyfiles#download · Rules in the pinned post`
- `#announcements` — `Releases and major news only. Same news as GitHub Releases — follow this channel for release pings.`
- `#general` — `Chat about CrabbyFiles and file management. Support questions go in #support so answers stay findable.`
- `#support` — `Setup help and "is this a bug?" Include your OS + version and CrabbyFiles version in every post.`
- `#bug-reports` — `Reproducible bugs only, using the pinned template. Confirmed bugs get moved to GitHub Issues for tracking.`
- `#feature-requests` — `One idea per post. Vote with 🦀 reactions. Check GitHub Issues first — it may already be tracked.`
- `#showcase` — `Show your CrabbyFiles: screenshots, themes, layouts, workflows. No self-promo unrelated to CrabbyFiles.`
- `#dev-log` — `Build-in-public updates from the maintainers: what shipped, what broke, what is next. Discussion in #general.`

## Permissions and slowmode

Roles (keep it minimal):

- **Maintainer** — server admin. Posts in `#welcome`,
  `#announcements`, `#dev-log`; pins, moves, and closes threads.
- **Moderator** (add only when a trusted non-maintainer exists) —
  manage messages and threads, timeout members. No admin.
- **@everyone / Member** — read all eight channels; post in `#general`,
  `#support`, `#bug-reports`, `#feature-requests`, `#showcase`; react
  everywhere; create threads in the three help/feedback channels.

Per-channel settings for @everyone:

| Channel | Send messages | Threads | Slowmode | Notes |
|---|---|---|---|---|
| `#welcome` | ❌ | ❌ | — | Maintainer-only; pin welcome + rules |
| `#announcements` | ❌ | ❌ | — | Maintainer-only; @everyone ping only for releases |
| `#general` | ✅ | ✅ | Off (5 s if spam appears) | Embed links + attach files on |
| `#support` | ✅ | ✅ (forum post) | 10 s | Attach files on (screenshots/logs) |
| `#bug-reports` | ✅ | ✅ (forum post) | 30 s | Attach files on; one bug per post |
| `#feature-requests` | ✅ | ✅ (forum post) | 30 s | One idea per post; 🦀 = vote |
| `#showcase` | ✅ | ✅ | 10 s | Attach files on; images expected |
| `#dev-log` | ❌ | ❌ | — | Maintainer-posted; react ✅, discuss in `#general` |

Server-wide suggestions:

- Verification level: **Medium** (verified email) once the server is
  public; **Low** is fine while it is invite-shared with early testers.
- Explicit media filter: scan messages from all members.
- New-member gate: if Community mode is enabled, turn on Rules
  Screening with the rules text below, and set `#welcome` as the
  community updates / rules channel where Discord asks.
- @everyone mentions: disable for @everyone role (Server Settings →
  Roles → @everyone → "Mention @everyone, @here, and All Roles" off).
  Maintainers ping @everyone only for releases in `#announcements`,
  never in `#dev-log` or `#general`.
- No bots until there is a concrete job for one (e.g. GitHub release
  webhook into `#announcements`). Every bot is another permission
  surface; add them one at a time with least privilege.
- Invite link: use the permanent invite in `COMMUNITY.md`
  (`https://discord.gg/wnRcmRS4hj`) everywhere; do not mint extra
  never-expiring invites.

## Pinned welcome text (`#welcome`, copy verbatim)

Post this as the first message in `#welcome` and pin it:

```text
🦀 Welcome to CrabbyFiles — one file explorer, identical on Windows, Linux, and Mac. Switch OS, keep your muscle memory.

Built from scratch in Rust: our own UI engine, renderer, and text engine. Pure Rust, audited pure-Rust crypto — no C, no frameworks. No telemetry, no ads, no account. ~14 MB idle RAM.

Windows x64: https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-suite-0.2.0-windows-x64.zip
Linux x86_64: https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-suite-0.2.0-linux-x86_64.zip
macOS Apple Silicon beta: https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-suite-macos-arm64.zip
macOS Intel beta: https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/crabby-suite-macos-x86_64.zip
Windows/Linux checksums: https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/SHA256SUMS.txt
macOS Apple Silicon checksums: https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/SHA256SUMS-macos-arm64.txt
macOS Intel checksums: https://github.com/crabbyfiles/crabbyfiles/releases/download/v0.2.0/SHA256SUMS-macos-x86_64.txt
💻 Source (MIT): https://github.com/crabbyfiles/crabbyfiles
📣 Releases: #announcements
🆘 Help: #support · 🐛 Bugs: #bug-reports · 💡 Ideas: #feature-requests

This is the unsigned v0.2.0 pre-release. Verify the zip against the checksum file for your platform before running it. Windows SmartScreen and macOS Gatekeeper may warn. The macOS beta is not notarized or tested on a real Mac; Wayland still needs real-compositor testing.

Bug reports with your OS + version are gold. Rules are in the next pinned post — short version: be kind, no spam.
```

## Rules text (copy verbatim)

Post as the second message in `#welcome` and pin it. If Rules
Screening is enabled, use the same text there (Discord caps each rule;
split on the numbers):

```text
📜 CrabbyFiles Discord rules

1. Be kind. Criticize the software all you want — with evidence is even better — but no personal attacks, harassment, or hate speech.
2. No spam or self-promotion. Sharing your CrabbyFiles setup in #showcase is welcome; advertising unrelated products, servers, or crypto is not.
3. Support and bug posts must include your OS + version and your CrabbyFiles version. Posts without them may be closed until added.
4. One issue per post, in the right channel: #support for help, #bug-reports for reproducible bugs, #feature-requests for ideas. Don't post the same issue in several places — link instead.
5. No piracy links, malware, or instructions to break the law. No sharing other people's private information.
6. Keep it safe for work and broadly on-topic. Off-topic chat is fine in #general; NSFW content is not, anywhere.
7. Maintainers may move, close, or delete threads and messages to keep the server usable, and may timeout or ban repeat offenders. Security issues: email hello@crabbyfiles.com instead of posting publicly.

By staying, you agree to Discord's Terms of Service and Community Guidelines.
```

## Support template (`#support`, pin verbatim)

Pin this in `#support`. If `#support` is a forum channel, also paste it
into the forum's post guidelines / default template:

```text
🆘 Before you post — copy this template:

**OS + version:** (e.g. Windows 11 24H2 / Ubuntu 24.04 / macOS 15)
**CrabbyFiles version:** (Settings → About, e.g. 0.1.3)
**What I was trying to do:**
**What happened instead:**
**What I already tried:**
**Screenshot:** (if it helps)

One question per post. If it turns out to be a bug, we'll move it to #bug-reports / GitHub Issues so it gets tracked.
```

## Bug-report template (`#bug-reports`, pin verbatim)

Pin this in `#bug-reports`. If `#bug-reports` is a forum channel, also
paste it into the forum's post guidelines / default template. The same
fields are required on GitHub Issues — a good Discord report should be
copy-pasteable into an issue:

```text
🐛 Bug report — copy this template:

**OS + version:** (e.g. Windows 11 24H2 / Ubuntu 24.04 / macOS 15)
**CrabbyFiles version:** (Settings → About, e.g. 0.1.3)
**Steps to reproduce:**
1.
2.
3.
**Expected:**
**Actual:**
**Screenshot or video:** (strongly preferred for UI bugs)
**Crash log:** (if it crashed: attach the file from the `crashes/` folder in the data directory, after checking it contains nothing private)

Reproducible every time, sometimes, or once? Say which. Confirmed bugs get a GitHub issue — we'll link it here and close the thread.
```

## Feature-request guidance (`#feature-requests`, pin verbatim)

```text
💡 One idea per post. Title it like a headline: "Add X so I can Y".

Include: the problem you're solving, how you do it today (Explorer/Finder/another tool), and what "done" looks like. Check GitHub Issues first — if it's already tracked, add your use case there instead.

Vote with 🦀 reactions on posts you want. Reactions inform priority; they don't guarantee a ship date. Ideas that become real work get a GitHub issue and a link back here.
```

## `#dev-log` cadence

`#dev-log` is the build-in-public journal: maintainer-posted,
read-and-react for everyone else, discussion redirected to `#general`
(or a thread on the dev-log post if a topic needs its own space).

- **Frequency:** 2–3 posts per week, matching the dev-post cadence in
  [`docs/MARKETING.md`](MARKETING.md). Never daily filler; a quiet week
  gets one honest "still on X, here's why" post instead of silence.
- **Triggers (post when one happens, don't wait for the schedule):**
  a release or pre-release build, a notable fix from a community bug
  report (credit the reporter), a measured performance change, a
  platform milestone (e.g. first real-Mac run), a known-limit change
  (signing status, indexer memory, Wayland proof).
- **Format (keep every post scannable):**

  ```text
  🦀 Dev log — <date>

  Shipped: <what landed, with test count / benchmark + methodology if cited>
  Broke / known limits: <what regressed or is still unproven, plainly>
  Next: <the one or two things being worked on>
  Ask: <specific tester request, e.g. "Mac testers: does Gatekeeper wording match the download page?">
  ```

- **Evidence rule:** screenshots, clips, or numbers with methodology —
  same honest-benchmarks guardrail as everywhere else. VM numbers are
  labeled VM numbers. No claim stronger than `MARKETING.md` approves.
- **No @everyone pings** in `#dev-log`. Releases additionally get an
  `#announcements` post (that one may ping); the dev-log post links to
  it rather than duplicating it.
- **Approval:** drafts are approved by Roshan before posting until the
  voice is trusted, per the guardrail in `MARKETING.md`.
- **Weekly roll-up:** the week's dev-log posts feed the weekly
  changelog post; nothing important should exist only in Discord —
  mirror release-relevant content to GitHub Releases / `CHANGELOG.md`.

## Moderation notes

- Answer support/bug posts within ~1 day, even if the answer is
  "reproduced, tracked in issue #N" or "need your OS + version".
- Close the loop publicly: when a Discord-reported bug is fixed, reply
  in the original thread with the version that fixes it.
- Move, don't scold: wrong-channel posts get moved/linked with a
  one-line pointer to the right channel and template.
- Spam/raid response: raise verification level, set `#general`
  slowmode to 30 s–2 min temporarily, and pause invites if needed;
  revert once it passes and note it in `#dev-log` if it affected users.
