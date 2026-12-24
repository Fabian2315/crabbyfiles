# Contributing to CrabbyFiles

Thanks for looking. This project is spec-driven, pure Rust, and
built on our own engine; please read this before opening a PR.

**Humans, LLM-assisted contributors, and LLM-only contributors
(an agent pointed at this repo by its operator) are all welcome.**
Start at https://crabbyfiles.com/contribute or read
[`AGENTS.md`](AGENTS.md) — it has the fast path: pick an
[`agent-ready`](https://github.com/crabbyfiles/crabbyfiles/issues?q=is%3Aissue+is%3Aopen+label%3Aagent-ready)
issue in the app you use most, comment "claiming", fork, run the
issue's verification commands, and open a PR disclosing your AI
assistance level. Issues labelled `human-needed` need real
hardware and are our scarcest resource. First response within
48 hours; you and your agent are credited by name when merged.

## Ground rules

- **Pure-Rust crates only, by exception.** The engine — UI,
  renderer, text, platform, file operations — is ours; no UI
  frameworks, no webview, no C/C++ FFI crates, no native build
  scripts. Audited pure-Rust crates are allowed where trust
  matters most (crypto/TLS first), exact-pinned, justified in
  writing, added to the CI allowlist, and covered by `cargo audit`
  (see `docs/adr/0002-pure-rust-dependencies.md` and
  `docs/DEPENDENCY_AUDIT.md`). A PR adding a dependency needs that
  justification up front; expect it to be scrutinized.
- **Spec first.** Implement against `docs/spec/BLUEPRINT.md` and
  `docs/spec/FEATURES.md`. For anything non-trivial, open an issue
  first so the design is agreed before code.
- **Honest limits.** If something is partial, mock-tested, or untested
  on real hardware, say so in code docs and the PR description. We
  would rather ship a documented limitation than a silent one.
- **Parsers are attack surface.** Anything parsing untrusted bytes
  (archives, images, fonts, network, PDFs) must be bounds-checked and
  covered by mutation/truncation tests that never panic.

## Development

```sh
cargo test --workspace          # all tests green, zero warnings
cargo fmt --all -- --check      # formatting clean
cargo check --workspace --target x86_64-pc-windows-gnu
cargo check --workspace --target aarch64-apple-darwin
```

- UI work must be verified with screenshots + simulated interaction
  (Xvfb in CI-like environments) and checked in light, dark, and
  glass themes (glass overlay panels — Settings, dialogs, menus —
  must stay opaque and readable).
- Performance-sensitive changes: measure against the budgets in
  `docs/PERFORMANCE.md` (≤30 MiB idle, ≤300 ms cold start, 100k-file
  folders without UI freeze) and report numbers in the PR.
- Update `docs/TRACKER.md` and `CHANGELOG.md` with your change.

## Commits and PRs

- Commit style: `phase-N: imperative summary` with a body explaining
  why, not just what.
- One logical change per PR; tests included; no unrelated reformatting.
- Describe how you verified: tests run, screenshots, hardware/OS if
  you tested on real Windows/Mac/Wayland (especially valuable —
  most development happens on Linux).

## Reporting bugs

Use the issue templates. OS + version + steps to reproduce are the
minimum; crash logs live in the data dir under `crashes/`. Security
issues: please don't attach private files; describe the input class
and we'll arrange a safe repro.

## License

CrabbyFiles is MIT-licensed (see `LICENSE`). By contributing, you
agree your contributions are licensed under the same MIT terms.

## First contribution

Start with `docs/GOOD_FIRST_ISSUES.md`: tester reports (real
Windows/Mac/Wayland/Arch/Samba), translation review, docs, and
scoped good-first-issues. Comment on an issue to claim it.
Labels: `agent-ready` (LLM-executable cold), `human-needed`
(real hardware), `good first issue`, `help wanted`, per-app
`app:<slug>`, `hacktoberfest` (in season), `testing-needed`,
`translation`, `docs`.

## AI disclosure

This project is AI/agent-driven with human direction and
hardware testing (AI:X, 0rwx.com). Contributions with AI
assistance are welcome under the same checks; disclose the
tool and level in your PR (template asks). Clean-room only:
do not paste code from projects whose license forbids it.

## Recognition and collaborator access

Merged contributors appear in the README contributor grid
automatically (generated from commit history) and are credited
by name and role in `CONTRIBUTORS.md`, `CHANGELOG.md`, and
release notes. Testers and bug reporters are credited in
`CONTRIBUTORS.md` and the changelog entry for the fix, even
without a commit. After 2-3 merged PRs or sustained testing/triage, ask
for collaborator access in Discord or an issue. Access is
earned through work, never mass-invited.
