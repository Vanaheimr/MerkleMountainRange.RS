# Merkle Mountain Range for Rust

[![CI](https://github.com/Vanaheimr/MerkleMountainRange.RS/actions/workflows/ci.yml/badge.svg)](https://github.com/Vanaheimr/MerkleMountainRange.RS/actions/workflows/ci.yml)
[![Nightly](https://github.com/Vanaheimr/MerkleMountainRange.RS/actions/workflows/nightly.yml/badge.svg)](https://github.com/Vanaheimr/MerkleMountainRange.RS/actions/workflows/nightly.yml)
[![Conformance CI](https://img.shields.io/github/actions/workflow/status/Vanaheimr/MMRConformanceTests/ci.yml?branch=master&label=Conformance%20CI)](https://github.com/Vanaheimr/MMRConformanceTests/actions/workflows/ci.yml)

Append-only Merkle Mountain Range (MMR) library for tamper-evident append-only log files with ECDSA/EdDSA/Post-Quantum signatures, RFC 3161 trusted timestamping, and RFC 4998 long-term validation.


## Features

- **MMR Core**: 1-based canonical post-order positions (`MmrPosition`), SHA-256 4-tag domain separation (`0x00` Leaf, `0x01` Internal, `0x02` Bag, `0x03` Root), `InMemoryMmrStore`, `FileMmrStore` (`VHRMMR01`) with crash-truncation of incomplete peak rollups, inclusion proofs (current & historical), and consistency proofs.
- **SecureLog & RotatingSecureLog**: `VHRLOG01` preamble with extensible `FrameFormat` registry, legacy preamble-less log compatibility, 3-file (+ `producers.idx`) power-loss recovery, bounded FIFO `ReplayProtectionStore`, and segmented `RotatingSecureLog` (`VHRSEG01` genesis anchors).
- **AsyncSecureLog**: Bounded Tokio channel with batch flushing, backpressure, and contiguous watermark-based `flush()` barriers.
- **Snapshot Signing & Verification**: Canonical `VHRSNAP2` (and V1 reader) + `VHRSGN01` envelope, ECDSA (P-256/384/521), Ed25519, Ed448, FIPS 204 ML-DSA-44/65/87, FIPS 205 SLH-DSA-SHA2-128s/f/192s/f/256s/f, signer certificate lifetime/key-binding/chain validation, and RFC 3161 trusted timestamping.
- **RFC 4998 ERS**: `EvidenceRecord` with DER IMPLICIT tagging, §5.1 time-stamp renewal, §5.2 hash-tree renewal, monotonicity and renewal-before-expiry checks.
- **CLI (`vmmr`)**: `selftest`, `info`, `verify`, `sign`, `verify-snapshot`, `keygen`, `ers` with `--json`, `--quiet`, `--verbose` flags.


## Conformance & Interoperability

Cross-implementation binary wire-format compatibility, frozen golden test vectors, 14-algorithm cryptographic cross-verification, RFC 3161 / RFC 4998 ERS interop, OpenSSL CLI checks, and comparative benchmarks are verified continuously in: **[Vanaheimr/MMRConformanceTests](https://github.com/Vanaheimr/MMRConformanceTests)** 

Sibling implementations & tools tested for byte-for-byte interoperability:

- **C# / .NET 11**: [Vanaheimr/MerkleMountainRange.NET](https://github.com/Vanaheimr/MerkleMountainRange.NET)
- **TypeScript**: [Vanaheimr/MerkleMountainRange.TS](https://github.com/Vanaheimr/MerkleMountainRange.TS)
- **Browser Validator WebApp**: [Vanaheimr/MMRValidator](https://github.com/Vanaheimr/MMRValidator) ([Live Demo](https://vanaheimr.github.io/MMRValidator/))


## Build & Test

```bash
cargo build --release
cargo test
cargo run --release --bin vmmr -- selftest
```
