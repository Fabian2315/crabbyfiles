# Dependency audit: hand-rolled vs pure-Rust crates

Date: 2026-12-14. Implements ADR 0002 (pure-Rust dependencies, own
engine). This is the adopt / keep-own / watch map and migration
order. **Update (same day): migration step 1 (crypto primitives)
has landed** — see "Step 1 status" below. **Update (same day):
step 2 (rustls) is prototyped and quarantined** — see "Step 2
status" below; the shipped TLS path is unchanged. The zero-external-crates
state described in the original audit no longer holds; the story
is now "pure Rust, own UI engine, audited pure-Rust crypto — no C,
no frameworks."

## Step 1 status (landed 2026-12-14)

Production crypto primitives now run on audited pure-Rust crates
behind the unchanged internal APIs in `foundation`
(`crypto.rs`, `aes.rs`, `verify.rs`), default-on — no feature flag,
so there is no build that silently prefers hand-rolled crypto:

| Primitive | Crate (exact pin) | Notes |
|---|---|---|
| SHA-224/256/384/512 | `sha2 =0.11.3` | `default-features = false`; SHA-224 exposed 2026-12-22 for checksum manifests, same crate |
| BLAKE2b-512 / BLAKE2s-256 (sequential) | `blake2 =0.11.0` | Promoted 2026-12-22 to a direct dep of `foundation` for checksum-manifest verification (GNU `b2sum`/`B2SUMS`, BSD BLAKE2 tags); already in the tree at this version as the `argon2` backend, so no new package and no CI-allowlist change (lockfile diff is one line under `foundation`). `default-features = false`, no features: sequential unkeyed hashes only, no alloc/reset/zeroize. The parallel BLAKE2sp tree mode remains our own code (the crate exposes no tree parameters). Audit status as for `argon2` above: no formal audit statement; RustCrypto implementation under ADR 0002's "audited or widely deployed" criterion. Verified against RFC 7693 vectors cross-checked with Python `hashlib` |
| SHA-1 (legacy formats only) | `sha1 =0.11.0` | Added 2026-12-16 for WinZip AES ZIP decryption (PBKDF2-HMAC-SHA1 key derivation, HMAC-SHA1 authentication) behind `foundation::crypto::{sha1,hmac_sha1,pbkdf2_hmac_sha1}`. SHA-1 is collision-broken and is never used for signatures or new designs; HMAC/PBKDF2 use is not affected by the collision attacks. `default-features = false`; its transitive deps (`digest`/`block-buffer`/`crypto-common`/`cpufeatures`/`cfg-if`) were already in the tree, so `sha1` is the only new package. **Audit status, honestly: no formal audit statement found; adopted under ADR 0002's "audited or widely deployed" criterion as the RustCrypto implementation, same basis as `sha2`/`hmac` above.** Pure Rust, MIT/Apache-2.0, no `links`, no C. Verified against RFC 3174/2202/6070 vectors and pyzipper-generated WinZip AES fixtures |
| HMAC-SHA256/384 | `hmac =0.13.0` | |
| HKDF-SHA256 | `hkdf =0.13.0` | empty salt = zeros, as before |
| AES-GCM 128/192/256 | `aes-gcm =0.11.1` | features `aes,alloc` only (no `getrandom`); AES-192 via the generic `AesGcm<Aes192, U12>` type |
| ChaCha20-Poly1305 | `chacha20poly1305 =0.11.0` | feature `alloc` only (no `getrandom`) |
| X25519 | `x25519-dalek =3.0.0` | `static_secrets,precomputed-tables,zeroize` |
| Ed25519 sign/verify | `ed25519-dalek =3.0.0` | `fast,zeroize`; verification uses `verify_strict` |
| ristretto255 group (nearby PAKE) | `curve25519-dalek =5.1.0` | Direct dep added for the SPAKE2-style PAKE; already in the tree at this version as the x25519/ed25519 backend, so no new package (lockfile diff is one line under `foundation`). Features `alloc,precomputed-tables,zeroize` — the set already enabled transitively; no `digest`/`rand_core`/`group` |
| AES block cipher (under our CMAC/CCM) | `aes =0.9.4` | Added 2026-12-16; already in the tree as the `aes-gcm` backend, so no new package. No features; AES-NI where available, fixslicing software otherwise, replacing our non-constant-time S-box implementation in the SMB signing/encryption path. CMAC/CCM constructions remain ours, dual-run tested against the reference; block decryption exposed 2026-12-16 for the legacy 7z AES-256-CBC archive coder (CBC construction ours in core `sevenzip`, KDF over the existing `sha2`; no new package) |
| P-256 ECDH (TLS secp256r1) | `p256 =0.14.0` | Added 2026-12-16, feature `ecdh` only (no `getrandom`/`ecdsa`/`pkcs8`/`pem`); replaces our variable-time double-and-add secret scalar multiplication. Brings the RustCrypto elliptic-curve tree (elliptic-curve, primefield, primeorder, ff, group, crypto-bigint, sec1/der/const-oid/base16ct, wnaf, num-traits, autocfg) — the same versions the quarantined rustls prototype already resolved. ECDSA/RSA *verification* remain ours (public-key-only) until step 2 |
| Argon2id vault KDF | `argon2 =0.6.0` | Added 2026-12-16 as a direct dep of `crates/crabby-security` (not `foundation`: vault is its only consumer). `default-features = false`, features `alloc,zeroize` only — no `password-hash` PHC surface, no `getrandom` (salt from our OS RNG), no `rayon`. Built transitive additions: `blake2 =0.11.0`, `base64ct =1.8.3` (plus already-present `digest`/`block-buffer`/`crypto-common`/`cpufeatures`); `password-hash 0.6.1`/`phc 0.6.1` appear in `Cargo.lock` as optional-feature metadata only and are never built (verified `cargo tree --target all`). **Audit status, honestly: no formal audit statement found in the crate README/repo; adopted under ADR 0002's "audited or widely deployed" criterion as the RustCrypto implementation, same basis as `sha2`/`hmac`/`x25519-dalek` above — deployment trust, not an audit.** Pure Rust, MIT/Apache-2.0, no `links`, no C. Replaces PBKDF2-HMAC-SHA256 as the vault default (OWASP Argon2id params 19 MiB/t=2/p=1); PBKDF2 retained read/migrate-only for legacy v1 vaults. Derivation verified against vectors cross-checked with the reference Argon2 implementation (argon2-cffi) |

- Our own implementations are kept, clearly labeled
  reference/fallback only: `foundation::crypto::reference`,
  `foundation::aes::reference`, `foundation::p256::reference`, and `verify::*_reference`.
  Dual-run tests check the crate-backed API against the reference
  implementation and the RFC/FIPS/NIST vectors for every migrated
  primitive (hashes/HMAC/HKDF over varied lengths and key sizes,
  AEAD cross-decrypt both ways including AES-192 and the SMB GMAC
  shape, X25519 incl. small-order peer, Ed25519 deterministic
  signature equality + rejection cases). The duplicate hand-rolled
  SHA-256 in `crabby-core` was removed; it delegates to
  `foundation::crypto` now.
- Full tree: 62 external crates in `Cargo.lock` (61 before the
  2026-12-16 `sha1` addition for WinZip AES; 56 before the
  2026-12-16 Argon2id addition: `argon2` direct, `blake2`/
  `base64ct` built transitive, `password-hash`/`phc` lockfile
  metadata only), all
  exact-pinned in `Cargo.lock`, all named at exact versions in the
  CI allowlist (`.github/workflows/ci.yml`), with `cargo audit
  --deny warnings` in the same job — replacing the old
  zero-dependency check in the same commit, per ADR 0002.
- No C/native build deps: no crate in the tree has a `links`
  attribute; the six build scripts present (`cpufeatures`,
  `curve25519-dalek`, `libc`, `num-traits`, `proc-macro2`,
  `quote`) are Rust cfg probes, none invoking `cc` or linking a
  native library. `libc` appears in `Cargo.lock` only as a
  target-specific transitive dep of `cpufeatures` (aarch64/
  loongarch64 CPU-feature detection) — pure-Rust FFI declarations,
  no C compiled. Licenses are MIT/Apache-2.0/BSD-3-Clause class
  (plus BSD-1-Clause as a `fiat-crypto` option and Unicode-3.0
  for `unicode-ident`). Full verified inventory: see
  "Verified inventory (2026-12-16, issue #11)" below.
- Deliberately **not** migrated yet: P-256 ECDSA verify and RSA
  verify (still ours, public-key-only operations; `rsa` adoption
  or the step-2 rustls switch removes them), the CMAC/CCM
  constructions themselves (ours, over the `aes` block cipher;
  adopting `cmac`/`ccm` crates is a possible follow-up), and TLS
  itself (step 2: rustls + own CryptoProvider glue).

## Step 2 status (prototype landed 2026-12-14, quarantined)

Full evaluation: `docs/RUSTLS_PROTOTYPE.md`. Summary:

- `crates/tls-rustls/` (`crabby-tls-rustls`) is excluded from the
  shipped workspace with its own `Cargo.lock`; it is an empty stub
  by default and everything real is behind the non-default
  `prototype` feature. No shipped crate depends on it; the app
  still uses our TLS 1.3 client, and the main lockfile/allowlist
  is untouched by the prototype. Quarantine also keeps rustls's
  optional aws-lc-rs/ring lockfile metadata out of the shipped
  tree.
- Provider chosen for the prototype: **rustls 0.23.48**
  (`default-features = false`, `std,tls12,custom-provider`) +
  **rustls-rustcrypto 0.1.0-pre.0** (`std,tls12,zeroize`), exact
  pinned. It now tracks the step-1 RustCrypto wave (sha2 0.11,
  aes-gcm/chacha20poly1305 0.11, dalek 3) plus p256/p384 0.14,
  rsa 0.10 (Marvin RUSTSEC-2023-0071 fixed), ecdsa 0.17,
  rustls-webpki 0.103.17. Writing our own glue (option 1 above)
  was judged duplicative: upstream glue is ~1,700 lines over the
  same primitives, and ours would be the unaudited copy.
- Alternatives re-evaluated: rustls-pure 0.15.6 (TLS 1.3 only, no
  RSA verification — refuses most real chains; has X25519MLKEM768
  PQ hybrid; watch), graviola/rustls-graviola 0.4.6 (s2n-bignum
  assembler, x86_64/aarch64 + modern CPU features only — breaks
  identical-everywhere; watch).
- Evidence: 13 hermetic loopback interop tests in CI (TLS 1.2+1.3,
  RSA+ECDSA, untrusted/wrong-host rejection, suite/group pinning,
  AEAD record-limit correction, config hardening, handshake
  deadline, `connect_over` seam)
  plus manual OpenSSL `s_server` interop in all four
  RSA/ECDSA × TLS 1.2/1.3 combinations. Real public servers not
  yet tested (dev VM egress is proxied); Windows/macOS feature
  builds untested.
- Prototype lockfile: 97 external crates named at exact versions
  (96 before the 2026-12-16 `sha1` addition via foundation)
  in the CI prototype allowlist (73 in the built Linux feature
  tree; the rest is never-built optional-feature metadata —
  ring/cc/serde class — and platform crates), CI tree check
  proves no ring/aws-lc-rs/cc is built, and `cargo audit
  --deny warnings` runs on it with one documented ignore
  (RUSTSEC-2024-0436, unmaintained `paste` proc-macro).
- **Blockers to a default switch** (details in
  `docs/RUSTLS_PROTOTYPE.md`): rustls-rustcrypto is a pre-release
  whose README says do not use in production and the glue is
  unaudited; Windows/macOS native root-store loading missing;
  no post-quantum hybrid; provider sharp edges (`paste`
  unmaintained, second randomness path via getrandom — the
  `confidentiality_limit: u64::MAX` edge is fixed in our wrapper,
  which now carries corrected AES-GCM suite limits); caller
  integration behind the `connect`/`connect_over` seam, binary
  size, and a real-server sweep not done; rustls 0.24 still dev.

## Verified inventory (2026-12-16, issue #11)

Full re-audit of the shipped workspace at `main` 2f157b9 against
`Cargo.lock`, every workspace manifest, the CI allowlist, and the
downloaded crate sources. Method: lockfile/manifest parsing,
`cargo tree --locked --target all --edges normal,build`,
`cargo tree --locked --duplicates` (nothing to print), and a
per-crate check of license, `links`, build scripts, and native
source files in the registry copies. `cargo-audit` is not
installed on the audit VM, so advisory status rests on the CI
`cargo audit --deny warnings` job, not a local run; no pinned
version is yanked in the local registry index cache.

Findings:

- **62 external crates** in `Cargo.lock` (112 packages total, 50
  workspace crates), all from crates.io with checksums, all named
  at exact versions in the CI allowlist — verified set-equal, no
  stale or missing entries. **60 are built** on at least one
  target; `password-hash`/`phc` are lockfile-only
  optional-feature metadata of `argon2`, never built (confirmed
  in the `--target all` tree).
- **12 direct dependencies**, all exact-pinned (`=x.y.z`) with
  `default-features = false`: 11 in `crates/foundation`
  (sha2, sha1, hmac, hkdf, aes-gcm, chacha20poly1305,
  x25519-dalek, ed25519-dalek, curve25519-dalek, aes, p256) and
  `argon2` in `crates/crabby-security`. No other workspace crate
  — and no dev- or build-dependency anywhere in the shipped
  workspace — depends on an external crate. The other 50 are
  transitive RustCrypto/dalek trait/backend crates, proc-macro
  support (syn/quote/proc-macro2/unicode-ident via
  curve25519-dalek-derive), and cfg probes.
- **No duplicates**: no crate name appears at two versions in
  the shipped lockfile. (The quarantined tls-rustls lockfile
  does carry two `getrandom` and two `syn` versions; it is not
  shipped, see Step 2 status.)
- **No C linkage**: no crate declares `links`, and no crate
  ships `.c`/`.h`/`.cpp`/assembly/object files. Six crates have
  build scripts — cpufeatures, curve25519-dalek, libc,
  num-traits, proc-macro2, quote — all Rust cfg/feature probes;
  none invokes `cc` or emits `rustc-link-lib`. `libc` is built
  only where cpufeatures needs it for CPU-feature detection
  (aarch64/loongarch64 class targets); it is pure-Rust FFI
  declarations and compiles no C. `fiat-crypto` is generated
  Rust field arithmetic, not native code. This fits the ADR
  0002 audited pure-Rust rule as documented per direct dep
  above; transitive crates inherit that justification through
  their parent, which is the honest limit of this audit — they
  were checked for license/linkage/native code, not individually
  code-reviewed.
- **Licenses**: 56 crates MIT/Apache-2.0 (either order or
  slash form), 4 BSD-3-Clause (curve25519-dalek, ed25519-dalek,
  x25519-dalek, subtle), `fiat-crypto`
  MIT/Apache-2.0/BSD-1-Clause, and `unicode-ident`
  (MIT/Apache-2.0) AND Unicode-3.0. All permissive; no copyleft.
- **Supply chain beyond Cargo**: `flake.lock` pins nixpkgs by
  revision + narHash (channel ref is nixos-unstable). Android
  declares no third-party dependencies. Python tooling is
  stdlib-only except Pillow (`PIL`) in screenshot/icon tools —
  dev-only, unpinned, never shipped. **Gap, honestly**: GitHub
  Actions are pinned by major-version tag only
  (actions/checkout@v5, actions/upload-artifact@v4,
  cachix/install-nix-action@v27, taiki-e/install-action@v2
  installing an unpinned cargo-audit) and the Rust toolchain
  floats on `dtolnay/rust-toolchain@stable`. That is weaker
  than the exact-pin standard applied to crates; pinning
  actions to full commit SHAs and the toolchain to a named
  version is recommended follow-up (not done here: correct
  SHAs could not be verified from the audit VM, and inventing
  them would be worse than the tags).

| Crate | Version | License | Kind | Via (lockfile parents) |
|---|---|---|---|---|
| `aead` | 0.6.1 | MIT/Apache-2.0 | transitive, built | aes-gcm, chacha20poly1305 |
| `aes` | 0.9.4 | MIT/Apache-2.0 | direct, built | aes-gcm, foundation |
| `aes-gcm` | 0.11.1 | Apache-2.0/MIT | direct, built | foundation |
| `argon2` | 0.6.0 | MIT/Apache-2.0 | direct, built | crabby-security |
| `autocfg` | 1.5.2 | Apache-2.0/MIT | transitive, built | num-traits |
| `base16ct` | 1.0.0 | Apache-2.0/MIT | transitive, built | elliptic-curve, sec1 |
| `base64ct` | 1.8.3 | Apache-2.0/MIT | transitive, built | argon2, phc |
| `blake2` | 0.11.0 | MIT/Apache-2.0 | transitive, built | argon2 |
| `block-buffer` | 0.12.2 | MIT/Apache-2.0 | transitive, built | cipher, digest |
| `cfg-if` | 1.0.5 | MIT/Apache-2.0 | transitive, built | chacha20, curve25519-dalek, sha1, sha2 |
| `chacha20` | 0.10.2 | MIT/Apache-2.0 | transitive, built | chacha20poly1305 |
| `chacha20poly1305` | 0.11.0 | Apache-2.0/MIT | direct, built | foundation |
| `cipher` | 0.5.2 | MIT/Apache-2.0 | transitive, built | aes, aes-gcm, chacha20, chacha20poly1305, ctr |
| `cmov` | 0.5.4 | Apache-2.0/MIT | transitive, built | ctutils |
| `const-oid` | 0.10.3 | Apache-2.0/MIT | transitive, built | der |
| `cpubits` | 0.1.1 | MIT/Apache-2.0 | transitive, built | aes, crypto-bigint, polyval |
| `cpufeatures` | 0.3.2 | MIT/Apache-2.0 | transitive, built | aes, argon2, chacha20, curve25519-dalek, poly1305, polyval, sha1, sha2 |
| `crypto-bigint` | 0.7.12 | Apache-2.0/MIT | transitive, built | elliptic-curve, primefield |
| `crypto-common` | 0.2.2 | MIT/Apache-2.0 | transitive, built | aead, cipher, digest, elliptic-curve, primefield, universal-hash |
| `ctr` | 0.10.1 | MIT/Apache-2.0 | transitive, built | aes-gcm |
| `ctutils` | 0.4.9 | Apache-2.0/MIT | transitive, built | aes-gcm, crypto-bigint, digest, phc, sec1, universal-hash |
| `curve25519-dalek` | 5.1.0 | BSD-3-Clause | direct, built | ed25519-dalek, foundation, x25519-dalek |
| `curve25519-dalek-derive` | 0.1.1 | MIT/Apache-2.0 | transitive, built | curve25519-dalek |
| `der` | 0.8.3 | Apache-2.0/MIT | transitive, built | sec1 |
| `digest` | 0.11.3 | MIT/Apache-2.0 | transitive, built | blake2, curve25519-dalek, elliptic-curve, hmac, sha1, sha2 |
| `ed25519` | 3.0.0 | Apache-2.0/MIT | transitive, built | ed25519-dalek |
| `ed25519-dalek` | 3.0.0 | BSD-3-Clause | direct, built | foundation |
| `elliptic-curve` | 0.14.3 | Apache-2.0/MIT | transitive, built | p256, primeorder |
| `ff` | 0.14.0 | MIT/Apache-2.0 | transitive, built | elliptic-curve, group, primefield, wnaf |
| `fiat-crypto` | 0.3.0 | MIT/Apache-2.0/BSD-1-Clause | transitive, built | curve25519-dalek |
| `ghash` | 0.6.0 | Apache-2.0/MIT | transitive, built | aes-gcm |
| `group` | 0.14.0 | MIT/Apache-2.0 | transitive, built | elliptic-curve, wnaf |
| `hkdf` | 0.13.0 | MIT/Apache-2.0 | direct, built | elliptic-curve, foundation |
| `hmac` | 0.13.0 | MIT/Apache-2.0 | direct, built | foundation, hkdf |
| `hybrid-array` | 0.4.16 | MIT/Apache-2.0 | transitive, built | block-buffer, crypto-bigint, crypto-common, elliptic-curve, inout, sec1, wnaf |
| `inout` | 0.2.6 | MIT/Apache-2.0 | transitive, built | aead, cipher |
| `libc` | 0.2.191 | MIT/Apache-2.0 | transitive, built | cpufeatures |
| `num-traits` | 0.2.19 | MIT/Apache-2.0 | transitive, built | crypto-bigint |
| `p256` | 0.14.0 | Apache-2.0/MIT | direct, built | foundation |
| `password-hash` | 0.6.1 | MIT/Apache-2.0 | transitive, lockfile-only | argon2 |
| `phc` | 0.6.1 | Apache-2.0/MIT | transitive, lockfile-only | password-hash |
| `poly1305` | 0.9.1 | Apache-2.0/MIT | transitive, built | chacha20poly1305 |
| `polyval` | 0.7.3 | Apache-2.0/MIT | transitive, built | ghash |
| `primefield` | 0.14.0 | Apache-2.0/MIT | transitive, built | p256, primeorder, wnaf |
| `primeorder` | 0.14.0 | Apache-2.0/MIT | transitive, built | p256 |
| `proc-macro2` | 1.0.107 | MIT/Apache-2.0 | transitive, built | curve25519-dalek-derive, quote, syn |
| `quote` | 1.0.47 | MIT/Apache-2.0 | transitive, built | curve25519-dalek-derive, syn |
| `rand_core` | 0.10.1 | MIT/Apache-2.0 | transitive, built | crypto-bigint, crypto-common, elliptic-curve, ff, group, primefield, x25519-dalek |
| `rustc_version` | 0.4.1 | MIT/Apache-2.0 | transitive, built | curve25519-dalek |
| `sec1` | 0.8.1 | Apache-2.0/MIT | transitive, built | elliptic-curve |
| `semver` | 1.0.28 | MIT/Apache-2.0 | transitive, built | rustc_version |
| `sha1` | 0.11.0 | MIT/Apache-2.0 | direct, built | foundation |
| `sha2` | 0.11.3 | MIT/Apache-2.0 | direct, built | ed25519-dalek, foundation |
| `signature` | 3.0.0 | Apache-2.0/MIT | transitive, built | ed25519 |
| `subtle` | 2.6.1 | BSD-3-Clause | transitive, built | crypto-bigint, ctutils, curve25519-dalek, ed25519-dalek, elliptic-curve, ff, group, hybrid-array, primefield, sec1 |
| `syn` | 2.0.119 | MIT/Apache-2.0 | transitive, built | curve25519-dalek-derive |
| `typenum` | 1.20.1 | MIT/Apache-2.0 | transitive, built | hybrid-array |
| `unicode-ident` | 1.0.27 | MIT/Apache-2.0+Unicode-3.0 | transitive, built | proc-macro2, syn |
| `universal-hash` | 0.6.1 | MIT/Apache-2.0 | transitive, built | poly1305, polyval |
| `wnaf` | 0.14.1 | Apache-2.0/MIT | transitive, built | primeorder |
| `x25519-dalek` | 3.0.0 | BSD-3-Clause | direct, built | foundation |
| `zeroize` | 1.9.2 | Apache-2.0/MIT | transitive, built | argon2, crypto-bigint, curve25519-dalek, der, ed25519-dalek, elliptic-curve, hybrid-array, primefield, sec1, x25519-dalek |

"Via" lists lockfile parents, which include optional-feature
edges that may not be built (e.g. `digest` under
curve25519-dalek, `hkdf` under elliptic-curve); the built set
above is from the `--target all` tree. `libc` counts as built
because some targets build it; Linux/Windows/macOS x86_64
builds do not.

Criteria per ADR 0002: pure Rust (no C/C++ FFI, no native build
scripts), audited or widely deployed where trust matters, small
transitive tree, MIT/Apache-2.0/BSD/ISC license, actively maintained.

## Headline finding: "rustls = pure Rust" is only half true

rustls itself (TLS 1.2/1.3 protocol, `rustls-webpki` X.509 path
validation) is pure, memory-safe Rust and heavily reviewed. But
rustls implements **no cryptography itself** — it delegates to a
pluggable `CryptoProvider`, and both first-party providers are
native code:

- `aws-lc-rs` (current default): Rust bindings over AWS-LC (C +
  assembly, BoringSSL-derived). Needs a C compiler/CMake-class build.
  FIPS path and post-quantum X25519MLKEM768 live here.
- `ring` (previous default, now deprecated by rustls for lacking
  post-quantum): C + assembly via `cc`.

Pure-Rust providers exist but are third-party and immature:
`rustls-rustcrypto` (self-described experimental/alpha, pins older
RustCrypto majors), `graviola` (x86-64/aarch64 only), `rustls-pure`
(TLS 1.3 only). None is endorsed/audited by the rustls project.

So ADR 0002's "rustls + rustls-webpki class" needs a provider
decision before any TLS migration. Options, in preference order:

1. **rustls + our own thin CryptoProvider glue over RustCrypto/dalek
   primitives** (the "glue is ours, primitives are not" pattern).
   Pure Rust, audited AEADs, we own ~hundreds of lines of trait
   glue instead of 6k lines of TLS/X.509. Glue must be reviewed and
   fuzzed; RSA verification is the awkward primitive (see below).
2. **rustls + rustls-rustcrypto**, once it leaves alpha and tracks
   current RustCrypto majors. Watch, don't adopt yet.
3. **OS TLS** (SChannel / SecureTransport / system OpenSSL):
   zero crates, OS-audited, but platform-divergent behavior and
   Linux has no single system TLS — breaks identical-everywhere.
4. **Relax pure-Rust for aws-lc-rs only**: strongest trust/FIPS/PQ
   story, but C build chain on all CI, bigger binary, story becomes
   "pure Rust except TLS crypto". Only if 1 proves unworkable;
   needs its own ADR amendment, not a silent exception.

Recommendation: prototype option 1 behind a feature flag, keep our
TLS 1.3 as fallback, compare against RFC 8448 vectors + real
servers, then decide. Do not ship default rustls/aws-lc-rs by
accident via default features — `default-features = false` always.

## Verdict table

| Area (our code) | Lines | Candidate crate(s) | Pure Rust? | Audit / deployment | License | Verdict |
|---|---|---|---|---|---|---|
| TLS 1.3 client (`foundation/tls.rs`, `tls_client.rs`) | 4,431 | `rustls` + provider (above) | Protocol yes; provider varies | rustls: multiple audits, ISRG/Prossimo, huge deployment | Apache-2.0/MIT/ISC | **Adopt (option 1)**, first migration |
| X.509 verify (`foundation/verify.rs`) | 1,571 | `rustls-webpki` | Yes | rustls project, widely deployed | ISC | **Adopt** with rustls |
| SHA-256/384/512, HMAC, HKDF (`crypto.rs`) | ~500 | `sha2`, `hmac`, `hkdf` (RustCrypto) | Yes | No formal audit statement; ubiquitous, constant-time aims | MIT/Apache-2.0 | **Adopt** |
| AES + AES-GCM (`aes.rs`, SMB/TLS) | 663+ | `aes-gcm` (+`aes`,`ghash`,`polyval`) | Yes | **NCC Group audit** (MobileCoin, 2020), no significant findings | MIT/Apache-2.0 | **Adopt** |
| ChaCha20-Poly1305 (`crypto.rs`) | ~200 | `chacha20poly1305` | Yes | **NCC Group audit**, same engagement | MIT/Apache-2.0 | **Adopt** |
| X25519 (`crypto.rs`) | ~150 | `x25519-dalek` / `curve25519-dalek` | Yes | No audit statement in README; dalek widely deployed, reviewed | BSD-3-Clause | **Adopt** |
| Ed25519 sign/verify (`verify.rs`, updates) | part | `ed25519-dalek` | Yes | No audit statement; widely deployed; use `verify_strict` | BSD-3-Clause | **Adopt** |
| P-256 ECDH/ECDSA (`p256.rs`) | 317 | `p256` (RustCrypto) | Yes | No audit statement; part of RustCrypto elliptic-curves | MIT/Apache-2.0 | **Adopt** |
| Vault KDF (PBKDF2-HMAC-SHA256, `crabby-security/vault.rs`) | part | `argon2` (RustCrypto) | Yes | No formal audit statement; widely deployed RustCrypto password-hashes implementation | MIT/Apache-2.0 | **Adopted 2026-12-16** (=0.6.0, alloc+zeroize only; see Step 1 table) |
| RSA verify (`verify.rs`) | part | `rsa` (RustCrypto) | Yes | One audit (Include Security, minor finding addressed); timing side-channel history (Marvin) — verify-only use lowers risk | MIT/Apache-2.0 | **Adopt, verify-only**, watch |
| ECDSA verify | part | `p256`/`p384` + `ecdsa` | Yes | As p256 | MIT/Apache-2.0 | **Adopt** |
| DEFLATE/gzip (`archive.rs`, `tar.rs`) | part | `flate2` + `miniz_oxide` backend (`rust_backend`) | Yes with rust_backend; **default backend is C zlib — must opt out** | miniz_oxide `forbid(unsafe)`, ubiquitous | MIT/Apache-2.0, miniz MIT/Zlib/Apache | **Adopt** (feature-pinned) |
| ZIP container (`archive.rs`) | 1,217 | `zip` | Yes (deflate via flate2) | Widely used; zip-slip is caller's job either way | MIT | **Watch** — our reader is fuzzed + slip-safe; adopt only if format coverage gaps bite |
| TAR (`tar.rs`) | 1,274 | `tar` | Yes | Ubiquitous (Cargo itself) | MIT/Apache-2.0 | **Watch** — same reasoning |
| bzip2 / xz / LZMA / zstd / 7z / RAR5 | 5,238 | `bzip2` (C!), `xz2` (C!), `lzma-rust`, `ruzstd`, `sevenz-rust`, `unrar` (C!) | Mixed; several are C bindings | Varies | Varies | **Keep own** — pure-Rust options are thinner here; our decoders are fuzzed, preview-scoped, caps enforced. Revisit per-format if a maintained pure-Rust crate matures |
| PNG (`render/image.rs`) | part | `png` (+`fdeflate`,`miniz_oxide`) | Yes, `forbid(unsafe)` in png/miniz_oxide | image-rs ecosystem; PNG decoder lineage used in Chromium/GNOME | MIT/Apache-2.0 | **Adopt** when touching image pipeline |
| JPEG (`render/jpeg.rs`) | 1,364 | `zune-jpeg` (no-SIMD features = `forbid(unsafe)`) or `jpeg-decoder` | Yes | image-rs default path; heavily fuzzed | MIT/Apache-2.0/Zlib | **Adopt** (zune-jpeg, SIMD off initially) |
| GIF (`render/gif.rs`) | 450 | `gif` | Yes, `forbid(unsafe)` | image-rs ecosystem | MIT/Apache-2.0 | **Adopt** with PNG/JPEG batch |
| WebP (`render/webp.rs`) | 2,412 | `image-webp` | Yes | image-rs; lossy+lossless maturing | MIT/Apache-2.0 | **Watch** — our VP8/lossless works; adopt when image-webp coverage ≥ ours |
| PDF (`render/pdf.rs`) | 3,860 | `lopdf` / `pdf` / `hayro` | Yes | lopdf maintained; hayro (from Typst ecosystem) promising renderer | MIT/Apache-2.0 | **Keep own / watch hayro** — rendering is product surface; no drop-in replacement |
| SMB2/3 (`core/smb.rs`) | 4,122 | `smb` / `pavao` (C libsmbclient!) | No mature pure-Rust client | — | — | **Keep own** — signing/encryption done; real-server interop test matters more than a crate swap |
| SFTP/SSH (`core/sftp.rs`) | 3,129 | `russh` | Yes (crypto via RustCrypto/dalek options) | Active, widely used | Apache-2.0 | **Watch** — russh is credible; our transport is verified vs OpenSSH. Adopt if SSH feature demands (agent, certs, rekey) outgrow ours |
| HTTP/WebDAV/FTP (`core/net.rs`) | 1,508 | `ureq` (rustls) | Yes if rustls provider pure; default pulls flate2 etc. | Widely used, blocking API fits us | MIT/Apache-2.0 | **Watch** — adopt after TLS decision; our client is small and adequate |
| Nearby Noise protocol (`core/nearby.rs`) | 2,321 | `snow` | Yes | Mature Noise implementation | MIT/Apache-2.0 | **Watch** — protocol is ours (PIN PSK, trust store); snow could replace handshake internals later |
| QR generation (`core/qr.rs`) | 758 | `qrcode` | Yes | Mature | MIT/Apache-2.0 | **Keep own** — tiny, done, no trust issue |
| WASM interpreter (`ui/wasm.rs`) | 3,278 | `wasmi` | Yes | Bytecode Alliance, audited-ish, mature | MIT/Apache-2.0 | **Watch** — plugin sandbox is security surface; wasmi adoption is a real candidate when plugin API stabilizes |
| Text/fonts (`crates/text`) | ~6k | `rustybuzz`, `ttf-parser`, `cosmic-text` | Yes | Servo/linebender lineage, mature | MIT/Apache-2.0 | **Keep own** — engine identity per ADR 0002; learn/collaborate, don't depend |
| UI/renderer/platform | ~50k | GPUI/egui/iced/wgpu | Rust, but frameworks | — | — | **Keep own** — ADR 0002 explicit |

Size impact estimate: TLS+crypto batch ≈ +0.5–1.5 MiB stripped
(rustls+webpki+RustCrypto/dalek, LTO, no aws-lc). Image batch
≈ +0.3–0.8 MiB. Budgets re-measured at migration, per ADR.

Transitive-tree warning: RustCrypto/dalek trait crates version in
waves (2026 wave: digest 0.11, aead 0.6, signature 3.0, dalek 3/5).
Pin exact versions, bump deliberately, `cargo-audit` + allowlist CI
check land in the same commit as the first dependency (ADR 0002).

## Migration order

1. **Crypto primitives behind existing internal APIs** — **done
   2026-12-14** for `sha2`/`hmac`/`hkdf`, `aes-gcm`,
   `chacha20poly1305`, `x25519-dalek`, `ed25519-dalek` (see "Step 1
   status" above; dual-run tests in tree). Remaining from this
   step: `p256` (ECDH/ECDSA) and RSA verify, plus AES-CMAC/CCM.
   This also de-risks nearby-share, SMB signing, SFTP, updates.
2. **TLS client**: rustls + rustls-webpki + pure-Rust
   CryptoProvider, feature-flagged, our TLS as fallback.
   **Prototype landed 2026-12-14** (rustls-rustcrypto glue rather
   than our own; see "Step 2 status"). Gate to default: provider
   non-pre release or reviewed own glue + fuzzing, native root
   stores, interop vs real HTTPS/WebDAV servers.
3. **Image decoders** (png/jpeg/gif) — preview of untrusted files
   is the second security surface; fuzzed ecosystem decoders win.
4. **DEFLATE** via flate2/miniz_oxide rust_backend where archives
   need it; keep container parsers (zip/tar/7z) ours for now.
5. **Watch-list re-evaluation** each release: russh, snow, wasmi,
   image-webp, hayro, rustls-rustcrypto maturity.

Explicitly not migrating: UI engine, renderer, text, platform,
file ops, SMB, archive containers, PDF renderer, QR. That is the
product; dependencies serve trust, not identity.

## Collaboration targets beyond glass

See `docs/ECOSYSTEM.md` for the glass/GUI table. Expansion targets
(starred from the crabbyfiles account 2026-12-14; engagement =
genuine issues/discussions only, builder disclosed, no spam):

| Project | Why | Engagement angle |
|---|---|---|
| [redox-os/redox](https://github.com/redox-os/redox) | Pure-Rust OS; long-term shell port target | Orbital/relibc/userspace needs; file-manager gap; our engine as future Redox shell candidate |
| [pop-os/cosmic-epoch](https://github.com/pop-os/cosmic-epoch) + [iced-rs/iced](https://github.com/iced-rs/iced) | COSMIC = proof a Rust desktop ships; iced is its toolkit | Distro packaging lessons, Wayland/portal/a11y interop, COSMIC Files peer comparison |
| [rustls/rustls](https://github.com/rustls/rustls) | TLS migration target | Pure-Rust CryptoProvider experience report once prototyped; provider documentation gaps |
| [RustCrypto](https://github.com/RustCrypto) (AEADs, hashes, elliptic-curves) | Crypto primitives adoption | Integration feedback, test vectors, constant-time questions |
| [servo/servo](https://github.com/servo/servo) | Rust engine at scale; text/layout heritage (rustybuzz/ttf-parser lineage) | Text shaping, font fallback, embedding lessons |
| [zed-industries/zed](https://github.com/zed-industries/zed) (GPUI) | Peer GPU UI framework; glassloom builds on it | GPU quad/scene design exchange; Linux support status |
| [dalek-cryptography](https://github.com/dalek-cryptography) | x25519/ed25519 adoption | verify_strict guidance, integration feedback |

Principles unchanged from ECOSYSTEM.md: star/follow, genuine
questions or measurements only, credit inspiration, Discord invite
at most once per repo, cross-share when relevant.
