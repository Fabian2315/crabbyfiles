# Good first issues and contributor ladder

CrabbyFiles is pre-release, MIT, pure Rust with its own UI engine,
and AI/agent-driven with human direction and hardware testing
(AI:X, see README disclosure). Contributors are welcome at every
level. No spam invites, no cold mass-mentions: pick an issue,
comment to claim it, ship a small PR.

## Ladder

1. **Tester** (no code): run a pre-release on real Windows, Mac,
   Wayland, Arch, or a Samba share. Report with screenshots.
   Real-hardware reports are our scarcest resource.
2. **Docs/translations**: fix a guide, review one of 7 language
   catalogs natively, add a screenshot.
3. **Good first issue**: scoped below, each with files + test hint.
4. **Help wanted**: larger slices from `docs/TRACKER.md`.
5. **Collaborator**: after 2-3 merged PRs or sustained testing,
   ask in Discord/issues for triage/write access. Earned, not
   mass-invited.

## Recognition

- Every merged contributor is credited in `CHANGELOG.md` and the
  release notes for that version.
- First real-user bug reporters are credited by handle (with
  permission to quote).
- Launch partners/creators: see crabbyfiles.com/creators.

## Live issues

Start here: [#753 Start here: contribute with or without an LLM](https://github.com/crabbyfiles/crabbyfiles/issues/753) (pinned).

`agent-ready` issues are scoped so an LLM can execute them cold
(goal, exact scope, acceptance checklist, verify commands);
`human-needed` issues need real hardware. Per-app labels
(`app:files`, `app:mail`, …) let you pick the app you use most.
Claim by commenting "claiming"; first response within 48 hours;
human and agent credited by name. See `AGENTS.md` and
https://crabbyfiles.com/contribute.

Agent-ready seed pool (2026-12-20):

- [Files: Windows name-audit property tests](https://github.com/crabbyfiles/crabbyfiles/issues/754)
- [Archive: Crabby-written ZIP/TAR extracted by third-party tools](https://github.com/crabbyfiles/crabbyfiles/issues/755)
- [PDF: ToUnicode CMap parser mutation sweep (slice of #10)](https://github.com/crabbyfiles/crabbyfiles/issues/756)
- [Image Viewer: EXIF parser mutation sweep (slice of #10)](https://github.com/crabbyfiles/crabbyfiles/issues/757)
- [Media: subtitle/lyrics parser mutation sweep (slice of #10)](https://github.com/crabbyfiles/crabbyfiles/issues/758)
- [Office: formula corpus — *IFS, MATCH/INDEX, wildcards](https://github.com/crabbyfiles/crabbyfiles/issues/759)
- [Mail: TNEF (winmail.dat) decoder mutation sweep (slice of #10)](https://github.com/crabbyfiles/crabbyfiles/issues/760)
- [Browser: public-suffix / same-site test vectors](https://github.com/crabbyfiles/crabbyfiles/issues/761)
- [Browser: CSS var()/calc() reference fixtures](https://github.com/crabbyfiles/crabbyfiles/issues/762)
- [Calendar: RRULE edge cases vs reference (BYWEEKNO/BYYEARDAY/WKST)](https://github.com/crabbyfiles/crabbyfiles/issues/763)
- [Notes: search correctness on a large synthetic corpus](https://github.com/crabbyfiles/crabbyfiles/issues/764)
- [Editor: rope vs naive-model property tests](https://github.com/crabbyfiles/crabbyfiles/issues/765)
- [Terminal: VT stream chunk-boundary equivalence](https://github.com/crabbyfiles/crabbyfiles/issues/766)
- [Paint: QOI/TGA/PPM codec round-trip + mutation (slice of #10)](https://github.com/crabbyfiles/crabbyfiles/issues/767)
- [Calculator: numeric correctness corpus vs reference](https://github.com/crabbyfiles/crabbyfiles/issues/768)
- [Clock: DST rules vs system tzdata (incl. Egypt/Cairo)](https://github.com/crabbyfiles/crabbyfiles/issues/769)
- [Clipboard: history codec round-trip + corruption (slice of #10)](https://github.com/crabbyfiles/crabbyfiles/issues/770)
- [Backup: restore-fidelity diff on Linux](https://github.com/crabbyfiles/crabbyfiles/issues/771)
- [Store: version-range edge corpus](https://github.com/crabbyfiles/crabbyfiles/issues/772)
- [Tasks: history downsampling/retention pure-logic tests](https://github.com/crabbyfiles/crabbyfiles/issues/773)
- [Suite i18n: French catalog native-speaker review (slice of #5)](https://github.com/crabbyfiles/crabbyfiles/issues/774)
- [Suite i18n: Arabic RTL + truncation screenshot QA (slice of #5/#11)](https://github.com/crabbyfiles/crabbyfiles/issues/775)
- [Terminal docs-vs-code: README keybindings verified](https://github.com/crabbyfiles/crabbyfiles/issues/776)
- [Paint screenshots: 125%/150% scale trio refresh (slice of #11)](https://github.com/crabbyfiles/crabbyfiles/issues/777)

Human-needed / umbrella issues:

- [#2 macOS real-hardware report](https://github.com/crabbyfiles/crabbyfiles/issues/2)
- [#3 Wayland real-compositor report](https://github.com/crabbyfiles/crabbyfiles/issues/3)
- [#4 Samba/Windows SMB interop](https://github.com/crabbyfiles/crabbyfiles/issues/4)
- [#5 Translation review, one catalog](https://github.com/crabbyfiles/crabbyfiles/issues/5)
- [#7 Arch makepkg + namcap](https://github.com/crabbyfiles/crabbyfiles/issues/7)
- [#9 Orca screen-reader pass](https://github.com/crabbyfiles/crabbyfiles/issues/9)
- [#10 Parser truncation/mutation tests](https://github.com/crabbyfiles/crabbyfiles/issues/10)
- [#11 Screenshot refresh 100%/125%/150%](https://github.com/crabbyfiles/crabbyfiles/issues/11)

First-time fork PRs show CI as `action_required` until a
maintainer approves the run — that is GitHub policy, not a
failure. Credit rules are in `CONTRIBUTORS.md`.

## Good first issues (seed list)

Each becomes a GitHub issue labelled `good first issue` +
`help wanted` (+ `hacktoberfest` in season). Items already live
above are opened from this list; the rest are opened as slots
free up, so the unclaimed list never drains to zero.

1. **Native translation review** (one language per PR): review
   catalog strings for natural wording. Files: i18n catalogs.
   Test: existing i18n tests.
2. **Arch/AUR makepkg verification**: run `makepkg` + `namcap`
   on Arch, report/fix PKGBUILD issues. Files: `packaging/aur/`.
3. **Wayland real-compositor test report**: run on sway/Hyprland/
   GNOME, file gaps (cursor, fractional scaling, popups, IME).
4. **macOS real-hardware test report**: Retina sharpness, Finder
   integration, Gatekeeper flow, IME. Screenshots required.
5. **Samba interop test**: connect to a real Samba/Windows share,
   report auth/list/read/write results. No credentials in issues.
6. **Orca screen-reader pass**: AT-SPI tree/actions with Orca,
   list missing roles/actions.
7. **Docs: keyboard shortcuts table** verified against the app.
8. **Screenshot refresh**: light/dark/glass at 100%/125%/150%.
9. **Parser truncation test**: add mutation cases for one archive
   or image parser; must never panic.
10. **Benchmark on your hardware**: run the built-in speed test,
    post numbers + machine specs in the benchmarks issue.

## Collaboration PRs outward

We contribute to peer Rust desktop projects first (rivetsoft/apps
#521, glacex#47, glassloom#7) with disclosure, clean-room code,
and tests. Mentions follow useful work, not outreach blasts.

## Communities (genuine, staggered)

Discord (own server), Mastodon/Bluesky/X dev-logs, LibHunt,
AlternativeTo, Changelog News, This Week in Rust via r/rust when
rules allow, awesome-list PRs max 3 staggered, directories after
50 stars (OpenAlternative) / stable release (SaaSHub).
