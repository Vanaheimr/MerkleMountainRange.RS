# AGENTS.md

Guidance for AI coding agents working in this repository (`vanaheimr-mmr` / `MerkleMountainRange.RS`).

## Project Overview

`vanaheimr-mmr` is the Rust 2024 (**zero `unsafe`**) implementation of the Vanaheimr **Merkle Mountain Range (MMR)** library and `vmmr` CLI, conforming to [MMRConformanceTests/SPEC.md](https://github.com/Vanaheimr/MMRConformanceTests/blob/master/SPEC.md):

- Core MMR (`MmrPosition`, `Sha256MmrHasher`, `InMemoryMmrStore`, `FileMmrStore`, inclusion & consistency proofs)
- `SecureLog` (`open_read_only`, `VHRLOG01` + legacy, 3-file full-payload recovery, OS-level `File::try_lock()` on `.vmmr.lock` with JSON PID payload + Drop cleanup), atomic `ReplayProtectionStore`, `RotatingSecureLog` (`VHRSEG01`, interior-gap rejection), and `AsyncSecureLog` (Tokio bounded channel)
- **22 signature algorithms**: ECDSA (`p256`/`p384`/`p521`), `ed25519-dalek`, `ed448-goldilocks-plus`, FIPS 204 `ml-dsa` (44/65/87 incl. RFC 9881 `seed`/`expanded`/`both`), **pure-Rust FIPS 205 SLH-DSA-SHA2** (`src/signing/slh_dsa.rs`, verified 18/18 byte-exact against official NIST ACVP KATs!), and **8 Hybrid Classical+PQC (`VHRHYB01`)** algorithms (`src/signing/hybrid.rs`)
- Panic-free ASN.1 DER (`MAX_ASN1_DEPTH = 64`), X.509 chain validation, RFC 3161 TSA client/verifier, and RFC 4998 `EvidenceRecord`
- Modular Cargo feature flags: `default = ["full"]`, `full`, `async`, `http`, `cli` (minimal `--no-default-features` build compiles cleanly)

## Repository Layout

```text
├── Cargo.toml                         # Edition 2024, MSRV 1.89 (File::try_lock), feature flags
├── src/
│   ├── lib.rs / error.rs / async_log.rs
│   ├── core/                          # position, hasher, proofs, store, mmr, frame_format, replay_protection, secure_log, rotating_secure_log
│   ├── signing/                       # algorithm, asn1, slh_dsa, hybrid, local_signer, snapshot_record, signed_snapshot, snapshot_signer, snapshot_verifier, rfc3161, ers
│   └── bin/vmmr.rs                    # CLI binary (8 MiB stack thread for Windows debug PQC compatibility)
└── tests/
    ├── conformance.rs                 # Core, SecureLog, writer locking, RotatingSecureLog, all 22 algorithms, ERS/X.509
    ├── cli.rs                         # CLI E2E tests (info, verify, append, prove/verify-proof, verify-chain, check-vectors, keygen/sign, ers)
    ├── fuzz_parsers.rs                # 2,500+ deterministic parser mutation tests asserting 0 panics
    ├── nist_acvp_kat.rs               # 27/27 official NIST ACVP FIPS 204 & 205 KATs (keyGen, deterministic sigGen, sigVer)
    └── data/nist-acvp-kat.json        # Self-contained NIST ACVP KAT fixture
```

## Build, Lint & Test Commands

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo check --no-default-features
cargo build --release --bin vmmr
cargo test --release
./target/release/vmmr selftest
```

## Critical Invariants & Security Rules

- **Zero `unsafe` code:** Do not introduce `unsafe` blocks anywhere in `src/` or `tests/`.
- **Zero panics on untrusted input:** Never use unchecked slice indexing (`[0]`, `[idx + 1]`) in `asn1.rs`, `rfc3161.rs`, `ers.rs`, `slh_dsa.rs`, `hybrid.rs`, `local_signer.rs`, or snapshot/log parsers — always use `.get(...)` returning `MmrError::InvalidData`.
- **Constant-time & zeroization:** Use `fixed_time_eq` (`subtle::ConstantTimeEq`) for all digest/hash comparisons and `zeroize` (`Zeroizing` / `Drop`) for secret key buffers and ephemeral keygen seeds. Set `0600` permissions on Unix when writing private key PEMs.
- **Fail-closed revocation:** `--check-revocation` / `check_revocation` MUST return `MmrError::NotSupported` (CLI exit code `2`) rather than silently succeeding.
- **Writer lock interoperability:** `SecureLog::open_with_options` acquires `File::try_lock()` on `.vmmr.lock`, writes `{"pid":...,"impl":"rust"}`, and removes `.vmmr.lock` on `Drop` (after closing handle so Windows unlink succeeds). `SecureLog::open_read_only` must never touch `.vmmr.lock`.
- **Windows stack size:** `ml-dsa` / `p521` / `slh_dsa` require larger stacks in debug mode; keep the 8 MiB stack worker in `vmmr.rs` and heavy PQC tests.

## Verification Checklist Before Finishing Changes

1. `cargo fmt --check` passes.
2. `cargo clippy --all-targets -- -D warnings` passes with **0 warnings**.
3. `cargo check --no-default-features` succeeds.
4. `cargo test --release` passes 100% (including `nist_acvp_kat`, `fuzz_parsers`, `cli`, `conformance`).
5. `vmmr selftest` passes.
6. Push commits to `origin`, `git1`, and `git2`.
