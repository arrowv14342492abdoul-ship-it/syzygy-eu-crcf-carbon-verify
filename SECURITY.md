# Security Policy

## Supported Versions

`@syzygy-pqc/eu-crcf-carbon-verify` is maintained under the Apache-2.0 open-source license by **Syzygy Holdings B.V.** (Netherlands, standalone EU entity).

| Version | Supported | Notes |
| :--- | :--- | :--- |
| `1.0.x` | Yes | Zero runtime dependencies (`node:crypto` built-ins only), 20 fail-closed EU CRCF `(EU) 2024/3012` + `(EU) 2026/2617` rules (`CRCF-01..20`), constant-time `SHA-512||SHA3-512` & domain-separated `SHA3-256` Merkle verification. |

## Regulatory & Cryptographic Honesty Notice

1. **Not an EU Commission-Recognized Certification Scheme:** This CLI provides technical QU.A.L.ITY audit automation and tamper-evident cryptographic provenance checks. Only certification schemes formally recognized by the European Commission under Implementing Regulation `(EU) 2025/2358` may issue official EU CRCF certificates.
2. **Non-CMVP Zero-Dependency Tooling:** Cryptographic commitment checks use Node.js `node:crypto` (`SHA-512`, `SHA3-512`, `SHA3-256`, `crypto.timingSafeEqual`) and do not claim FIPS 140-3 CMVP module certification.

## Reporting a Vulnerability

Report security vulnerabilities privately via GitHub Security Advisories at `https://github.com/arrowv14342492abdoul-ship-it/syzygy-eu-crcf-carbon-verify/security/advisories/new` or `security@syzygy-pqc.eu`.
