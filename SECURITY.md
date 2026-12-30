# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.x     | Yes       |

## Reporting a Vulnerability

If you discover a security vulnerability in `vanaheimr-mmr`, please **do not** open a public GitHub issue.

Instead, report it privately via GitHub Security Advisories on the repository (`https://github.com/Vanaheimr/MerkleMountainRange.RS/security/advisories/new`) or contact the maintainers at GraphDefined GmbH directly with:

1. A clear description of the vulnerability and its impact.
2. Minimal reproduction steps or a proof-of-concept input.
3. Any suggested remediation or mitigation.

## Cryptographic & Implementation Guarantees

- **Zero `unsafe` code** across the crate.
- **Constant-time comparisons** (`subtle::ConstantTimeEq`) for all hash and root digest checks.
- **Secret key zeroization** (`zeroize`) on drop for SLH-DSA keys, cached ML-DSA expanded DER buffers, and ephemeral key generation seeds; `0600` file permissions on Unix for generated private keys.
- **Fail-closed verification**: unknown signature algorithm OIDs, unrecognized critical X.509 extensions, missing RFC 3161 nonces, missing CMS `contentType == id-ct-TSTInfo`, OID mismatches, and unsupported `--check-revocation` requests fail closed rather than silently succeeding.
- **Bounded untrusted parsing**: ASN.1 DER nesting depth is capped at 64 levels, TSA HTTP responses are capped at 4 MiB, and snapshot/ERS file reads are capped at 64 MiB.
