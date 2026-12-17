# Security Policy

## Scope & Cryptographic Notes
- **Educational & Verification Purpose Only:** This toolkit verifies checksums, Merkle proofs, and signatures; it is not a production hardware wallet or key custody vault.
- **Constant-Time Checksums:** Base58Check and Merkle root comparisons use `crypto.timingSafeEqual` to eliminate timing comparison leaks.
- **Zero External Dependencies:** Eliminates third-party npm supply-chain attack surface.

## Reporting a Vulnerability
Do **not** open public GitHub issues for unpatched cryptographic or validation bugs. Report privately via GitHub Security Advisories on `AlainRahal/bitcoin-cryptography-verifier`.
