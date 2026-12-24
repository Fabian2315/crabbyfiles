# rustls TLS prototype (ADR 0002 step 2): evaluation and status

Date: 2026-12-14. Status: **prototype landed, quarantined, not
shipped.** The app still uses our own TLS 1.3 client
(`foundation::tls_client`) in every default build. This document is
the evidence record for the step-2 decision; the dependency-policy
summary lives in `docs/DEPENDENCY_AUDIT.md` ("Step 2 status").

## What was built

`crates/tls-rustls/` (`crabby-tls-rustls`), a separate crate that:

- is **excluded from the shipped workspace** (root `Cargo.toml`
  `exclude`) and carries **its own `Cargo.lock`**, so the main
  lockfile, CI allowlist, and app binary are
  byte-for-byte unaffected. This matters because rustls's optional
  `aws-lc-rs`/`ring` dependencies appear in any lockfile that
  resolves rustls, even when never built — quarantine keeps that
  metadata out of the shipped tree entirely;
- compiles to an **empty stub by default**; everything real is
  behind the non-default `prototype` feature, and no shipped crate
  depends on it;
- with `--features prototype`, wires **rustls 0.23.48**
  (`default-features = false`, features `std,tls12,custom-provider`
  — `custom-provider` turns any implicit aws-lc-rs/ring default
  provider into a hard error) to **rustls-rustcrypto
  0.1.0-pre.0** (`default-features = false`, features
  `std,tls12,zeroize`), the RustCrypto organization's pure-Rust
  `CryptoProvider` over RustCrypto/dalek primitives. Exact pins,
  per ADR 0002;
- offers TLS 1.3 suites before TLS 1.2 (upstream provider lists
  TLS 1.2 first; our wrapper reorders), only ECDHE+AEAD suites
  (3× TLS 1.3, 6× TLS 1.2), key exchange X25519/secp256r1/
  secp384r1, certificate verification by rustls-webpki 0.103.17;
- corrects the provider's AES-GCM `confidentiality_limit`
  (upstream `u64::MAX` on every suite) to the RFC 8446 §5.5
  2^24-record limit in leaked-once suite copies, so rustls
  KeyUpdates TLS 1.3 connections instead of encrypting past
  the AEAD limit under one key (2026-12-16);
- client config fails closed on an empty root store or malformed
  ALPN, disables session resumption and 0-RTT (policy decision
  for the switch, not a library default), and requires Extended
  Master Secret for TLS 1.2; `connect`/`connect_with_timeout`/
  `connect_over` mirror the shipped client's seam (overall
  handshake deadline, CONNECT-tunnel socket + separate server
  name) and `PrototypeTlsStream::shutdown` sends close_notify.
  Read-side truncation is stricter than the shipped client:
  EOF without close_notify is an `UnexpectedEof` error;
- reuses the shipped client's trust anchors for parity:
  `roots_from_foundation`/`system_roots` convert
  `foundation::tls_client::RootStore` (same `$SSL_CERT_FILE` /
  Windows `ROOT` store / Unix bundle discovery), so the
  prototype trusts exactly what the shipped path trusts;
- includes a manual interop probe
  (`cargo run --manifest-path crates/tls-rustls/Cargo.toml
  --features prototype --example probe -- <host> <port> [ca.pem]`)
  and hermetic loopback tests (`tests/interop.rs`, test-only
  openssl-generated CA + RSA/ECDSA leaves for `localhost`).

CI (`.github/workflows/ci.yml`, Linux job) checks the prototype
explicitly: fmt, stub test, `--features prototype` test, a named
allowlist for the prototype lockfile, a `cargo tree` assertion
that ring/aws-lc-rs/cc are absent from the built tree, and
`cargo audit` on the prototype lockfile (one documented ignore,
below). Default CI jobs are unchanged.

## Provider evaluation (2026-12-14)

The audit's headline finding stands: rustls the protocol library
is pure Rust and heavily reviewed, but it implements no
cryptography itself; both first-party providers (aws-lc-rs, ring)
are C/assembly and out under ADR 0002. The pure-Rust options:

| Provider | Version | Verdict |
|---|---|---|
| **rustls-rustcrypto** (RustCrypto org) | 0.1.0-pre.0 | **Prototyped.** Now tracks the current RustCrypto wave we already pin (sha2 0.11, aes-gcm 0.11, chacha20poly1305 0.11, dalek 3, p256/p384 0.14, rsa 0.10), so it shares primitives with step 1 instead of duplicating older majors. TLS 1.2+1.3, RSA+ECDSA+Ed25519 verify, ~1,700 lines of glue. Blockers below. |
| rustls-pure (Furnace project) | 0.15.6 | Watch. Impressive testing story (Wycheproof, OpenSSL/GnuTLS interop, `forbid(unsafe_code)`, X25519MLKEM768 post-quantum hybrid), but **TLS 1.3 only and no RSA verification at all** — it refuses any chain with an RSA signature, which is most of the public web and many WebDAV servers. Wrong shape for a general file-explorer client today; interesting if RSA-free ever becomes viable, and its PQ hybrid is the one capability rustls-rustcrypto lacks. No outside audit; single-project maintainer. |
| graviola / rustls-graviola (ctz) | 0.4.6 | Watch. Fast, builds with rustc only, arithmetic largely from formally verified s2n-bignum — but that means **assembler routines**, not pure-Rust source; **x86_64/aarch64 only** with post-2014 CPU feature requirements (aes/ssse3/avx2/adx/bmi2/pclmulqdq), which breaks identical-everywhere (32-bit, riscv, older CPUs, some Android ABIs). Self-described "very new, exercise due caution". |
| Our own thin CryptoProvider glue | — | Feasible but not chosen for the prototype: upstream glue is ~1,700 lines over the same primitives; writing ours would duplicate it and make the security-critical glue *our* unaudited code instead of the RustCrypto org's. Revisit only if rustls-rustcrypto stalls — the wrapper API here (`provider()`) is the seam where own glue would slot in. |
| OS TLS / aws-lc-rs exception | — | Unchanged from the audit: platform divergence / C build chain. Needs its own ADR amendment if ever chosen. |

## Evidence gathered

- **Loopback tests (in CI):** 13 interop tests — TLS 1.3 and
  TLS 1.2, RSA and ECDSA leaves, echo round-trips including
  256 KiB across records, default config prefers TLS 1.3,
  untrusted CA rejected, wrong hostname rejected, provider suite/
  group list pinned exactly, AES-GCM record-limit correction,
  config hardening (empty roots, bad ALPN, no 0-RTT, EMS),
  handshake deadline against a silent peer, and the
  `connect_over` + close_notify seam.
- **Cross-implementation (manual, 2026-12-14, OpenSSL 3.0.13
  `s_server -www` + probe):** all four combinations connected and
  fetched HTTP 200 — RSA/TLS 1.3 (`TLS13_AES_128_GCM_SHA256`),
  RSA/TLS 1.2 (`TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`),
  ECDSA/TLS 1.3, ECDSA/TLS 1.2
  (`TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256`).
- **Not tested:** real public websites. The dev VM's egress goes
  through an HTTP proxy, so direct TCP/TLS to the internet fails
  for any client (OpenSSL included); a real-server sweep needs a
  machine with direct egress or a proxy-aware harness. Windows/
  macOS builds of the feature are also untested (CI feature check
  is Linux-only for now).
- **Dependency tree:** prototype lockfile has 97 external crates
  (96 before the 2026-12-16 `sha1` addition via foundation);
  73 are in the built feature tree on Linux (the rest is
  optional-feature metadata — ring/cc/shlex/serde and friends,
  never built — plus platform crates for Windows/WASI). The
  shipped workspace lockfile is untouched by the prototype. New direct
  crates beyond step 1's families: rustls, rustls-webpki,
  rustls-pki-types, rustls-rustcrypto, p256, p384, rsa, ecdsa,
  elliptic-curve and their RustCrypto trait/support tree,
  getrandom 0.4 (OS randomness for the provider; note our shipped
  code uses its own `fill_random` instead), once_cell, untrusted,
  subtle (already transitive), paste (proc-macro, see below).
  No crate in the built tree has a `links` attribute or compiles
  C; CI asserts ring/aws-lc-rs/cc absence from the tree.
- **cargo audit:** prototype lockfile audited in CI with
  `--deny warnings` and exactly one ignore:
  RUSTSEC-2024-0436 (`paste` 1.0.15 unmaintained — a compile-time
  proc-macro pulled in by rustls-rustcrypto, no runtime code).
  The historical `rsa` Marvin timing advisory (RUSTSEC-2023-0071)
  is fixed in rsa 0.10, which is what the provider pins.

## Blockers before this could become the shipped TLS path

1. **rustls-rustcrypto is a pre-release that says do not use it
   in production** (0.1.0-pre.0, README warning verbatim). No
   outside security audit of the provider glue; the primitives
   are the step-1 set plus p256/p384/rsa/ecdsa, which have their
   own audit caveats in `docs/DEPENDENCY_AUDIT.md`. Gate: a
   non-pre release with the warning removed, or our own reviewed
   glue, plus a fuzzing pass over the handshake surface.
2. **Root-store loading on macOS.** Windows now loads native
   roots (the `ROOT` certificate store via CryptoAPI, in the
   shipped client's `RootStore::from_system`, which the
   prototype reuses). macOS still reads the Unix PEM bundle
   paths / `$SSL_CERT_FILE` (`/etc/ssl/cert.pem` exists there
   but is not the Keychain trust store); a default switch needs
   native macOS root loading or a bundled-roots decision.
3. **No post-quantum key exchange** (no X25519MLKEM768; groups
   are X25519/P-256/P-384). Browsers and aws-lc-rs rustls offer
   the hybrid by default now. Decide whether that is a launch
   requirement or a follow-up; rustls-pure shows a pure-Rust
   ML-KEM path exists (ml-kem crate) if we later write/adopt
   glue that includes it.
4. **Provider sharp edges:** `confidentiality_limit: u64::MAX`
   on every suite and TLS 1.2 suites listed before TLS 1.3 are
   both corrected in our wrapper (2026-12-16); remaining:
   `paste` unmaintained in the tree, getrandom as a second
   OS-randomness path beside our `fill_random`.
5. **Integration work not done:** `crabby-core::net` still calls
   `foundation::tls_client` directly and there is no runtime
   switch; the prototype now mirrors the shipped client's
   `connect`/`connect_over`/`shutdown` seam and has an explicit
   no-resumption/no-0-RTT policy, but caller migration,
   client-cert support decision, binary-size re-measurement
   (audit estimate +0.5–1.5 MiB) once it is linked into the
   app, and the real-server interop sweep from a
   direct-egress machine remain.
6. **rustls 0.24 is in dev** (0.24.0-dev.3 at evaluation time)
   and will require explicit provider passing everywhere; pin
   stays on 0.23.48 until 0.24 is stable and the provider
   supports it.

## Decision

Keep the prototype quarantined and CI-checked so the evaluation
stays current (dependency bumps will surface breakage early),
keep shipping our TLS 1.3 client, and re-evaluate when
rustls-rustcrypto cuts a non-pre release or rustls 0.24 stabilizes
— whichever first forces a fresh look. Flipping the default is a
separate, deliberate change gated on the blockers above, not a
feature-flag toggle someone enables casually.
