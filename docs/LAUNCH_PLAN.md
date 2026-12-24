# Launch Plan — CrabbyFiles

Status: going public (2026-12-13). Repo: github.com/crabbyfiles/crabbyfiles.
License decided: **MIT** (`LICENSE` in repo). CI restored
(`.github/workflows/ci.yml`) — public-repo Actions are free. Soft launch
first; announcement posts wait for the blocking items below. The product is real and broad; the launch risk is
not features, it's first contact on real Windows/Mac hardware.

## Positioning

**One-liner:** One file explorer, identical on Windows, Linux, and Mac —
switch operating systems, keep your muscle memory.

**Supporting claims (all demonstrable, none inflated):**

- 3.7 MB single executable, ~14 MB idle RAM, window in ~6 ms
- 100,000-file folders open without freezing (~350 ms in a weak VM)
- Parallel copy engine: 10,000 small files ~4x faster than sequential
  in our VM benchmark (rustyfiles-class approach)
- Nearby sharing between Windows/Linux/Mac with PIN/QR pairing and
  end-to-end encryption — AirDrop-style, cross-platform
- Built from scratch in Rust: own UI engine, renderer, text engine,
  TLS 1.3, archive/image/PDF codecs, WASM plugin interpreter.
  Pure Rust, audited pure-Rust crypto — no C, no frameworks.
- No telemetry, no ads, no account.

**Audience, in order:**

1. People switching Windows → Linux (or dual-booting) who want one
   familiar file manager everywhere. This is the emotional hook.
2. Power users frustrated with Explorer/Finder slowness on huge folders
   and small-file copies.
3. Rust / systems programmers who will appreciate the from-scratch
   engine and pure-Rust constraint (HN, r/rust).

**Anti-positioning (say it plainly, it builds trust):** not a pixel clone
of Explorer; Windows now proven on one real machine (fixed2 retest pending),
Mac/Wayland not yet; unsigned builds until signing is sorted.

## Name: CrabbyFiles (decided 2026-12-13)

The product was renamed from the working name "Unify Explorer" to
**CrabbyFiles** — playful, says Rust (Ferris the crab) + files in one
word, in the rustyfiles tradition, and avoids both Microsoft's
"Explorer" trademark and Ubiquiti UniFi search confusion. Domain
**crabbyfiles.com** is registered and configured in Vercel; the
landing/download page lives there. Binary name: `crabbyfiles`.
Icon: orange crab on deep navy (`assets/icon.svg`,
`tools/make-icon.py`). Config/data directories, shell integration,
nearby-share service type (`_crabby-share._tcp`), plugin host module
(`crabby`), and `CRABBY_*` environment hooks were renamed with
migration shims for pre-rename installs (legacy config dirs move on
first launch, `UNIFY_*` env vars still honored, stale shell
registrations cleaned up on apply).

GitHub repo is `crabbyfiles/crabbyfiles` (public).
Remaining name task: trademark sanity check
(USPTO/EUIPO) before the public launch posts.

## Demo video scripts

### 30-second cut (social / README hero)

| Time | Visual | Caption/VO |
|---|---|---|
| 0–3s | Explorer opening a 100k folder, spinner | "File Explorer, 100,000 files…" |
| 3–6s | Ours opening same folder instantly, smooth scroll | "…ours. Same folder." |
| 6–11s | Copy 10,000 small files, progress flies; Explorer counter crawls in split-screen | "10,000 small files. Parallel copy engine." |
| 11–17s | Right-click → Share nearby → phone/PC appears → PIN match → transfer completes | "AirDrop-style sharing. Windows to Linux." |
| 17–23s | Same window on Windows, then Linux, then Mac — identical UI, tabs/panes | "One file explorer. Every OS. Same muscle memory." |
| 23–27s | Task Manager: 14 MB RAM; file size 3.7 MB | "3.7 megabytes. No telemetry." |
| 27–30s | Logo + name + URL | "Download free." |

Rules: real hardware, real files, no sped-up footage (state it in the
caption), captions burned in (most views are muted), vertical 9:16 and
horizontal 16:9 cuts.

### 2-minute cut (YouTube / Product Hunt / website)

1. **Hook (0–15s):** the 30s script's first three beats.
2. **The switch story (15–45s):** migration wizard importing bookmarks,
   path translation table (C:\Users → /home), identical shortcuts.
3. **Power features montage (45–90s):** dual pane, column/gallery
   views, Spacebar Quick Look, content search with snippets, archives
   as folders, embedded terminal, tags/Git badges, command palette.
4. **Nearby sharing deep beat (90–110s):** QR pairing, trusted device,
   encrypted transfer with progress/pause.
5. **Under the hood (110–120s):** "Own UI engine, own TLS, own codecs,
   pure Rust, audited crypto — 100k lines of Rust" + download CTA.

## README hero rewrite (draft)

Replace the current top of README.md with:

```markdown
# CrabbyFiles

**One file explorer, identical on Windows, Linux, and Mac.**
Switch operating systems — keep your muscle memory.

![demo](docs/demo.gif)

- **Fast where Explorer isn't:** 100,000-file folders open without
  freezing; parallel copy engine for small files; instant indexed
  search including file contents.
- **Nearby sharing, cross-platform:** AirDrop-style transfers between
  Windows, Linux, and Mac — PIN/QR pairing, end-to-end encrypted.
- **Tiny and honest:** one 3.7 MB executable, ~14 MB idle RAM,
  no telemetry, no ads, no account.
- **Built from scratch in Rust:** own UI engine, renderer, text engine,
  TLS 1.3, and codecs. Pure Rust, audited pure-Rust crypto — no C,
  no frameworks.

[Download](#download) · [User guide](docs/USER_GUIDE.md) ·
[Performance numbers](docs/PERFORMANCE.md) · [Privacy](docs/PRIVACY.md)

> Pre-release. Linux build is verified; Windows/macOS builds are
> cross-compiled and type-checked, awaiting broad hardware testing.
> Bug reports with your OS/version are gold.
```

Keep the existing Status/Features/Screenshots sections below the hero;
update screenshots to the current polished UI (screenshot-current-*.png)
and remove stale ones. Note: PNGs currently can't be pushed through the
GitHub connector (text-only) — hero images need a manual git push from a
local clone, or host images in a release asset.

## Launch channels sequence

Do not launch everywhere the same day. Sequence builds proof and lets
early bugs get fixed before the biggest audiences.

1. **Soft launch (week 0):** GitHub repo public, release with binaries,
   README hero, issue templates live. Share with a handful of testers
   on real Windows/Mac/Linux. Fix first-contact bugs.
2. **r/rust + Hacker News "Show HN" (week 1):** angle = from-scratch
   engine, pure Rust + audited crypto, numbers. HN title style:
   "Show HN: A file explorer that's identical on Windows/Linux/Mac,
   built from scratch in Rust". Be present in comments all day;
   honesty about untested platforms plays well here.
3. **r/linux + r/windows (week 1–2, staggered):** angle per audience —
   r/linux: "switching from Windows without relearning your file
   manager + nearby sharing with Windows PCs"; r/windows: "faster than
   Explorer on huge folders and small-file copies, with AirDrop-style
   sharing". Follow each sub's self-promo rules; lead with the demo
   video/GIF, not a download link.
4. **Product Hunt (week 2–3):** only once Windows build is proven and
   installer is signed (or SmartScreen story is handled). PH rewards
   polish + a maker comment with the story.
5. **Ongoing:** short demo clips (copy race, 100k folder, nearby share)
   for X/YouTube Shorts/TikTok; changelog posts per release;
   "built in public" dev log if energy allows.

Never buy votes, never cross-post identical text, disclose "I built
this" everywhere.

## Pre-launch checklist

### Blocking (do not launch without)

- [ ] Windows smoke test on real Windows 10 + 11: launch, browse,
      copy/move/delete, clipboard, drag in/out, context menus,
      settings, nearby share to/from Linux, uninstall cleanly
- [ ] macOS smoke test on a real Mac (Apple Silicon): same list +
      Gatekeeper flow documented
- [ ] Wayland compositor test (GNOME + KDE) and X11 test
- [ ] Nearby share over a real LAN, two physical devices, both directions
- [x] License decision: **MIT** (2026-12-13), `LICENSE` in repo,
      `license = "MIT"` in every crate
- [ ] Code signing (pending, user decision/budget): Windows
      Authenticode cert or Azure Trusted Signing (or accept SmartScreen
      warnings and document them in release notes), macOS Developer ID
      ($99/yr) + notarization. Until then every release note must state
      builds are unsigned with checksums for verification.
- [ ] Installers: Windows (Inno Setup script exists — verify), Linux
      (.desktop/install.sh verified; consider Flatpak/AppImage),
      macOS .app bundle (script exists — verify on Mac)
- [x] Name/trademark/domain decision (see above) + reserve domain,
      GitHub org, social handles (accounts live 2026-12-13; trademark
      sanity check still open)
- [ ] Crash-free first run: migration wizard, default settings,
      no-config startup on all three OSes
- [ ] Update mechanism: manifest host + signing key configured, or
      explicitly ship without auto-update and say so

### Important (launch week)

- [ ] Website: one page — hero demo, downloads per OS, screenshots,
      privacy statement, changelog link. Static, no trackers.
- [x] README hero + curated screenshots (light/dark, tracked in git)
- [ ] Demo GIF/video (30s cut, real hardware)
- [ ] GitHub issue templates (bug/feature) + CONTRIBUTING refresh
      — added alongside this plan
- [ ] Release notes + checksums (SHA-256) for every binary
- [ ] Support expectations stated: response time, where to report,
      known-issues list
- [ ] Analytics-free metrics: GitHub release download counts, stars,
      issue volume — no in-app telemetry (privacy doc already promises
      none; keep it that way)
- [ ] Press/creator kit: logo, screenshots, one-pager, demo video files

### Nice to have

- [ ] Built-in speed test (rustyfiles-style) so users verify claims
- [ ] Flatpak/AppImage, winget, Homebrew cask submissions
- [ ] Localization of deeper dialogs beyond main chrome

## Platform accounts (done 2026-12-13)

Official channels are live and cross-linked; full directory in
[`docs/COMMUNITY.md`](COMMUNITY.md), voice/cadence/guardrails in
[`docs/MARKETING.md`](MARKETING.md).

- Website https://crabbyfiles.com · Email hello@crabbyfiles.com
- X https://x.com/CrabbyFiles · Reddit https://www.reddit.com/user/crabbyfiles
- Discord https://discord.gg/wnRcmRS4hj · YouTube https://www.youtube.com/@CrabbyFiles
- Bluesky https://bsky.app/profile/crabbyfiles.com · Mastodon https://mastodon.social/@crabbyfiles
- Instagram https://www.instagram.com/crabbyfiles · Product Hunt https://www.producthunt.com/@crabbyfiles
- Hacker News https://news.ycombinator.com/user?id=crabbyfiles

Announcement posts remain staggered per the sequence above
(soft -> r/rust -> Show HN -> Product Hunt); drafts approved by Roshan,
no fake engagement, honest benchmarks only.

## Risks

- **Defender/SmartScreen false positive:** unsigned Rust binaries with
  shell integration get flagged (rustyfiles' README carries this exact
  warning). Mitigations: code signing, submit false-positive reports to
  Microsoft, reproducible builds, checksums, build-from-source docs.
- **Trademark:** name is now CrabbyFiles (no "Explorer"/UniFi issue); still do a USPTO/EUIPO sanity check before launch posts.
  Mitigate by renaming before launch or keeping descriptive use clean.
- **First-contact bugs:** Windows/Mac/Wayland/GPU/LAN paths are
  type-checked/mock-tested only. A crashy launch thread is the biggest
  reputational risk — hence soft launch + staggered channels.
- **Support load:** three OSes × file-manager edge cases (network
  shares, permissions, weird filesystems). Templates + known-issues
  page + honest scope statements keep it survivable.
- **Comparison trap:** rustyfiles/Files/Explorer comparisons will
  happen; compete on cross-platform + sharing + size, concede polish
  gaps gracefully, ship fixes fast.
- **Security scrutiny:** own TLS/crypto/codecs invite audit questions.
  Publish the honest-limits docs; welcome reports; fix loudly.

## Metrics to watch (analytics-free)

- GitHub: stars/day, release downloads per OS, issue count + severity,
  time-to-first-response
- Conversion: downloads → (self-reported) daily use via issues/discussions
- Quality: crash reports per release, Defender false-positive reports
- Channel: which post drove downloads (referrer-free: ask in release
  notes / watch timing)
- Retention proxy: update-check manifest hits if update server exists
  (aggregate counts only, no identifiers — disclose in PRIVACY.md)

Success at 30 days: proven on all three OSes, no launch-blocking bugs
open, a few hundred real users, one channel that clearly works.
