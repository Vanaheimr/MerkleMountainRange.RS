# Changelog

All notable changes to `vanaheimr-mmr` are documented in this file.

## [1.1.0] - 2026-12-30

### Added
- **Hybrid (Classical + Post-Quantum) Signatures (`VHRHYB01`)**:
  - Added 8 composite `SignatureAlgorithm` variants (`HybridEd25519MlDsa44`, `HybridEcdsaP256MlDsa44`, `HybridEd25519MlDsa65`, `HybridEcdsaP384MlDsa65`, `HybridEd448MlDsa87`, `HybridEcdsaP521MlDsa87`, `HybridEd25519SlhDsaSha2_128f`, `HybridEcdsaP256SlhDsaSha2_128f`) with OIDs `1.3.6.1.4.1.62850.1.1`..`.8`.
  - Domain-separated pre-image `VHRHYB01 || uint16_be(len(oid)) || oid || SHA-512(msg)`, composite wire format, and PKCS#8 / SPKI composite PEM encoding.
- **Read-Only Storage APIs**:
  - `FileMmrStore::open_read_only`, `SecureLog::open_read_only`, and `RotatingSecureLog::verify_chain_read_only` / `verify_chain_read_only_detailed`.
- **CLI Commands & Flags**:
  - `vmmr append <dir> --data <utf8> [--producer <id> --seq <int64>] [--json]`
  - `vmmr verify-chain <root-dir> [--json]`
  - `vmmr check-vectors <golden-vectors.json> [--json]`
  - `vmmr verify <dir> --recover` (read-only by default; `--recover` performs 3-file recovery).
  - `vmmr sign --tsa-hash <alg>` support.
- **Optional Cargo Features**: `default = ["full"]`, `full`, `async`, `http`, `cli` so minimal `--no-default-features` builds work cleanly without Tokio/Reqwest/Serde.
- **Memory Zeroization & Unix Permissions**: `zeroize` on SLH-DSA secret keys, cached ML-DSA expanded DER, and ephemeral keygen seeds; `0600` permissions on generated private key PEM files on Unix.

### Fixed
- `RotatingSecureLog::verify_chain` now rejects missing intermediate segments (`seg_id != prev_seg_id + 1`).
- `RotatingSecureLog::rotate_locked` now initializes the next segment and writes its genesis anchor before swapping out the active segment.
- `SecureLog` 3-file power-loss recovery now validates full payload length (`last_offset + header_size + last_payload_len <= log_len`) with checked arithmetic.
- `ReplayProtectionStore::rewrite_file` now uses atomic temp-file + `sync_data` + rename (Windows-safe).
- CLI global flags (`--json`, `--quiet`, `--verbose`) now work before `ers` subcommands (e.g., `vmmr --json ers verify ...`).
- `SignedSnapshot` now preserves `raw_record_bytes` so legacy `VHRSNAP1` signatures verify over exact signed bytes.
- `SnapshotVerifier` now fails verification on verifier/snapshot OID mismatch.
- `MmrPosition` now uses checked/overflow-safe arithmetic.
- Hardened ASN.1 DER, CMS, X.509, RFC 3161, and RFC 4998 ERS parsers against untrusted input (zero panics, max nesting depth 64, bounded HTTP/file reads, X.690 `2.x` OIDs with `x >= 48`, mandatory TSA nonce & CMS `contentType == id-ct-TSTInfo`, TSA EKU `id-kp-timeStamping`, CA `BasicConstraints`/`pathLenConstraint`/`KeyUsage`/critical extensions, real `RSASSA-PSS-params` parsing, per-chain ERS digest consistency, 1-element `PartialHashtree[0]` pass-through, fail-closed `--check-revocation`).
