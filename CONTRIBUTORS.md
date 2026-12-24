# Contributors

CrabbyFiles is built in the open. This page credits everyone who
helps — code, testing on real hardware, bug reports, translation,
docs, and ecosystem feedback. Roles are stated honestly: claiming
an issue, testing, or giving feedback is credited as exactly that,
not as merged code.

The avatar grid in the [README](README.md#contributors) is
generated from GitHub commit history
([contrib.rocks](https://contrib.rocks)) and updates automatically
when a contributor's first PR is merged. People whose help is not
a commit — testers, reporters, reviewers — are credited here.

## Core

| Who | Role |
| --- | --- |
| [Roshan Kumar Singh](https://github.com/roshan1595) | Creator and maintainer. Product direction, scope and launch decisions, real-hardware testing (notably Windows). |
| [crabbyfiles](https://github.com/crabbyfiles) | Project account. Most commits land here: Muse (Meta's AI agent) writes most code, docs, website, and outreach under Roshan's direction — see the AI disclosure in the README. |

## Community contributors

| Who | Contribution | Status |
| --- | --- | --- |
| [Rutonzu](https://github.com/Rutonzu) | Claimed [issue #6](https://github.com/crabbyfiles/crabbyfiles/issues/6) and merged [PR #8](https://github.com/crabbyfiles/crabbyfiles/pull/8) — verified the keyboard shortcuts table in the user guide against the key handlers (`Ctrl+Shift+V`, `F6` vs `Tab`, `Esc`). First community contributor to claim an issue and merge a PR. | Merged (PR #8) |
| [ezherulutas](https://github.com/ezherulutas) (with Claude / Claude Code, AI:R + AI:W + AI:X, human-reviewed) | First contributor through the agent-ready issue funnel: claimed three issues the day they opened and merged three test-only, mutation-checked PRs — Task Manager history boundaries/retention/non-finite cases ([#773](https://github.com/crabbyfiles/crabbyfiles/issues/773) → [PR #778](https://github.com/crabbyfiles/crabbyfiles/pull/778)), Clipboard codec + history-store truncation/cap sweeps ([#770](https://github.com/crabbyfiles/crabbyfiles/issues/770) → [PR #779](https://github.com/crabbyfiles/crabbyfiles/pull/779), which also surfaced the ASCII-punycode round-trip and quoted-printable cap findings), and Image Viewer hostile EXIF in both byte orders ([#757](https://github.com/crabbyfiles/crabbyfiles/issues/757) → [PR #780](https://github.com/crabbyfiles/crabbyfiles/pull/780)). Tested on real macOS aarch64 hardware. Followed up with two fix PRs closing the findings those tests surfaced: Task Manager history span measured from earliest to latest sample ([#783](https://github.com/crabbyfiles/crabbyfiles/issues/783) → [PR #784](https://github.com/crabbyfiles/crabbyfiles/pull/784)) and Clipboard all-ASCII punycode labels ending with the RFC 3492 delimiter so they round-trip ([#781](https://github.com/crabbyfiles/crabbyfiles/issues/781) → [PR #785](https://github.com/crabbyfiles/crabbyfiles/pull/785)), and Clipboard quoted-printable refusing only on real output size ([#782](https://github.com/crabbyfiles/crabbyfiles/issues/782) → [PR #786](https://github.com/crabbyfiles/crabbyfiles/pull/786)). Second round the same day: six more claimed issues merged — Paint QOI/TGA/PPM codec sweeps ([#767](https://github.com/crabbyfiles/crabbyfiles/issues/767) → [PR #787](https://github.com/crabbyfiles/crabbyfiles/pull/787)), Browser public-suffix canonical vectors + exception-rule fix ([#761](https://github.com/crabbyfiles/crabbyfiles/issues/761) → [PR #790](https://github.com/crabbyfiles/crabbyfiles/pull/790)), Store version-range edge corpus + non-ASCII refusal ([#772](https://github.com/crabbyfiles/crabbyfiles/issues/772) → [PR #791](https://github.com/crabbyfiles/crabbyfiles/pull/791)), PDF ToUnicode CMap mutation sweep + u32::MAX bfrange fix ([#756](https://github.com/crabbyfiles/crabbyfiles/issues/756) → [PR #799](https://github.com/crabbyfiles/crabbyfiles/pull/799)), Mail TNEF/RTF mutation sweep + UTF-8 panic fix ([#760](https://github.com/crabbyfiles/crabbyfiles/issues/760) → [PR #800](https://github.com/crabbyfiles/crabbyfiles/pull/800)), and Media subtitle/lyrics mutation sweep + dropped-line counting ([#758](https://github.com/crabbyfiles/crabbyfiles/issues/758) → [PR #801](https://github.com/crabbyfiles/crabbyfiles/pull/801)). Twelve merged PRs in one day. Third round (2026-12-21): seven more reference-corpus PRs merged — Terminal VT chunk-boundary equivalence ([PR #812](https://github.com/crabbyfiles/crabbyfiles/pull/812)), Editor rope model sweep + empty-chunk fix ([PR #813](https://github.com/crabbyfiles/crabbyfiles/pull/813)), Calculator numeric corpus ([PR #814](https://github.com/crabbyfiles/crabbyfiles/pull/814)), Office formula corpus + *IFS error propagation ([PR #815](https://github.com/crabbyfiles/crabbyfiles/pull/815)), Browser CSS var()/calc() fixtures ([PR #816](https://github.com/crabbyfiles/crabbyfiles/pull/816)), Clock DST vs tzdata 2026f + Havana fix ([PR #817](https://github.com/crabbyfiles/crabbyfiles/pull/817)), and Calendar RRULE vs dateutil/RFC 5545 + UTC UNTIL/EXDATE/RDATE fix ([PR #818](https://github.com/crabbyfiles/crabbyfiles/pull/818)). Nineteen merged PRs total. | Merged (PRs #778, #779, #780, #784, #785, #786, #787, #790, #791, #799, #800, #801, #812, #813, #814, #815, #816, #817, #818) |
| [ItsYoshiSaikono](https://github.com/ItsYoshiSaikono) | Claimed agent-ready issues and merged two test PRs (2026-12-21): Notes search over a 5,000-note corpus ([PR #802](https://github.com/crabbyfiles/crabbyfiles/pull/802)) and ZIP/TAR extraction verified against Python ([PR #819](https://github.com/crabbyfiles/crabbyfiles/pull/819)), and Search unit-conversion/compound calculator answer verification ([issue #822](https://github.com/crabbyfiles/crabbyfiles/issues/822) → [PR #847](https://github.com/crabbyfiles/crabbyfiles/pull/847)). | Merged (PRs #802, #819, #847) |
| [Affan0786isOP](https://github.com/Affan0786isOP) (LLM-only, ChatGPT, AI:R / AI:W / AI:X as disclosed in the PR) | Removed 18 closed entries from the contributor seed list and tightened the offline README/manifest checker to reject duplicate or renamed app-table rows ([issue #852](https://github.com/crabbyfiles/crabbyfiles/issues/852) → [PR #857](https://github.com/crabbyfiles/crabbyfiles/pull/857)). | Merged (PR #857) |
| [jain05vaibhav](https://github.com/jain05vaibhav) | Claimed two agent-ready issues on 2026-12-20 and merged both (2026-12-21): adversarial Windows namecheck property tests plus minimal `suggest_safe_name` fixes ([issue #754](https://github.com/crabbyfiles/crabbyfiles/issues/754) → [PR #866](https://github.com/crabbyfiles/crabbyfiles/pull/866)) and Terminal README default-keybindings documentation verified against the code ([issue #776](https://github.com/crabbyfiles/crabbyfiles/issues/776) → [PR #867](https://github.com/crabbyfiles/crabbyfiles/pull/867)). | Merged (PRs #866, #867) |
| [KBVKarthik](https://github.com/KBVKarthik) | Matched the Image Viewer docs/manifest format claims to the code — PCX in the claimed formats, XMP read sources corrected (JPEG APP1, PNG iTXt compressed or not, WebP, TIFF/BigTIFF tag 700), and magic-bytes-win decoding documented ([issue #824](https://github.com/crabbyfiles/crabbyfiles/issues/824) → [PR #868](https://github.com/crabbyfiles/crabbyfiles/pull/868)); then pinned M3U/PLS/XSPF playlist round trips and hostile entries with tests — Unicode corpus, 10,000-entry cap, truncation sweep, traversal policy ([issue #821](https://github.com/crabbyfiles/crabbyfiles/issues/821) → [PR #879](https://github.com/crabbyfiles/crabbyfiles/pull/879), AI:W disclosed, tested on Windows); then Spanish catalog wording/terminology review ([PR #979](https://github.com/crabbyfiles/crabbyfiles/pull/979)) and French catalog wording/terminology review ([PR #990](https://github.com/crabbyfiles/crabbyfiles/pull/990)). | Merged (PRs #868, #879, #979, #990) |
| [Fabian2315](https://github.com/Fabian2315) | German i18n ([PR #898](https://github.com/crabbyfiles/crabbyfiles/pull/898)), Clock solar/NOAA ([PR #944](https://github.com/crabbyfiles/crabbyfiles/pull/944)), natural-sort corpus ([PR #947](https://github.com/crabbyfiles/crabbyfiles/pull/947)), omnibox classification ([PR #948](https://github.com/crabbyfiles/crabbyfiles/pull/948)), calculator unit-conversion accuracy ([PR #949](https://github.com/crabbyfiles/crabbyfiles/pull/949)), Paint flood-fill geometry ([PR #953](https://github.com/crabbyfiles/crabbyfiles/pull/953)), Backup exclude-glob matching ([PR #957](https://github.com/crabbyfiles/crabbyfiles/pull/957)), Calendar ICS line folding ([PR #958](https://github.com/crabbyfiles/crabbyfiles/pull/958)), and Mail 125%/150% fractional-scale captures ([PR #989](https://github.com/crabbyfiles/crabbyfiles/pull/989)), Arabic/German Files layout QA ([PR #1001](https://github.com/crabbyfiles/crabbyfiles/pull/1001)), and Paint 125%/150% fractional-scale captures ([PR #1011](https://github.com/crabbyfiles/crabbyfiles/pull/1011)); also reported the Mail sidebar overlap in [issue #991](https://github.com/crabbyfiles/crabbyfiles/issues/991). | Merged (PRs #898, #944, #947, #948, #949, #953, #957, #958, #989, #1001, #1011) |
| [mitaliudani](https://github.com/mitaliudani) | Offline Markdown link and anchor checker ([PR #950](https://github.com/crabbyfiles/crabbyfiles/pull/950)) and preserving inline links inside Markdown footnotes ([PR #968](https://github.com/crabbyfiles/crabbyfiles/pull/968)). | Merged (PRs #950, #968) |
| [eddyflores100-lang](https://github.com/eddyflores100-lang) | Editor branching undo compared against a snapshot model ([issue #915](https://github.com/crabbyfiles/crabbyfiles/issues/915) → [PR #970](https://github.com/crabbyfiles/crabbyfiles/pull/970)). | Merged (PR #970) |
| [jay23606](https://github.com/jay23606) | Natural-sort ordering corpus ([PR #946](https://github.com/crabbyfiles/crabbyfiles/pull/946), closed as duplicate of merged #947 with credit). | Credited (PR #946) |
| [willowform-studio](https://github.com/willowform-studio) | Claimed Korean catalog translation review ([issue #5](https://github.com/crabbyfiles/crabbyfiles/issues/5)). | In progress |
| [u/zelenin](https://www.reddit.com/user/zelenin) | First real-user bug report: Arch Linux blank-text screenshot ([issue #1](https://github.com/crabbyfiles/crabbyfiles/issues/1)), then confirmed the v0.1.3 fix on Arch. Credited in the changelog. | Tester / reporter |

## Ecosystem feedback and collaboration

These projects and people have not contributed code to CrabbyFiles;
they are credited for substantive feedback and collaboration that
improved it.

| Who | Contribution |
| --- | --- |
| [Rivetsoft](https://github.com/rivetsoft) (maintainer [ulinaaron](https://github.com/ulinaaron)) | Mastodon feedback on the glass backdrop cache that shaped the region-sized downsampled snapshot work; reviewed our collaboration PR [rivetsoft/apps#521](https://github.com/rivetsoft/apps/pull/521). |
| [Glassloom](https://github.com/cloakyard/glassloom) (maintainer [sumitsahoo](https://github.com/sumitsahoo)) | Detailed glass-rendering discussion in [glassloom#7](https://github.com/cloakyard/glassloom/issues/7) — backdrop copies, blur LOD, refraction — that informed our CPU glass optimization. |
| [Glacex](https://github.com/artemtsitronov/glacex) | Peer discussion on text shaping, IME, and accessibility in [glacex#47](https://github.com/artemtsitronov/glacex/issues/47). |
| Tris Oaten ([No Boilerplate](https://www.youtube.com/@NoBoilerplate)) | Flagged the missing AI disclosure in our outreach, which led to the public AI disclosure and AI:X badge in the README and website. |

## How credit works

- **Merged PRs:** your GitHub avatar appears in the README
  contributor grid automatically (it is generated from commit
  history), and you are named in `CHANGELOG.md` and the release
  notes for that release.
- **Testing and bug reports:** credited in this file and in the
  changelog entry for the fix, with a link to the issue. A useful
  report from real hardware we do not own — Mac, Wayland, Arch,
  Samba — is as valuable as a code change.
- **Claimed issues:** listed here as in progress when claimed and
  assigned, and updated to merged when the PR lands.
- **Translation and docs:** credited the same way as code.
- **Collaborator access:** after 2–3 merged PRs or sustained
  testing/triage, ask in Discord or an issue. Access is earned
  through work, never mass-invited (see `CONTRIBUTING.md`).

Want to be on this list? Start with
[`docs/GOOD_FIRST_ISSUES.md`](docs/GOOD_FIRST_ISSUES.md) and claim
an issue.
