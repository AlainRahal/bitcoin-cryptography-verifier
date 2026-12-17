# Architecture — bitcoin-cryptography-verifier

## System Overview
A zero-dependency educational reference implementing Bitcoin's core cryptographic verification primitives directly on top of Node.js `node:crypto` (`SHA-256`, `RIPEMD-160`, and `secp256k1`).

## Cryptographic Primitives & Standards Covered
1. **Hash Commitments (`sha256`, `hash256`, `hash160`):**
   - Block-header commitments and transaction IDs use double SHA-256 (`HASH256`).
   - Public-key and script commitments use `RIPEMD-160(SHA-256(x))` (`HASH160`).
2. **Address Checksum Verification:**
   - **Legacy (`Base58Check`):** 4-byte `HASH256` checksum verified in constant time via `crypto.timingSafeEqual`.
   - **SegWit v0 (`BIP-173` Bech32) & Taproot v1 (`BIP-350` Bech32m):** BCH polymod error detection with strict witness-version spec separation (`v0 -> 1`, `v1+ -> 0x2bc830a3`) and mixed-case rejection.
3. **SPV Consensus Merkle Proofs (`computeMerkleRoot`, `generateMerkleProof`, `verifyMerkleProof`):**
   - Converts big-endian display transaction hashes to internal little-endian byte order, duplicates odd leaves per Bitcoin Core rules, and validates `O(log n)` inclusion paths against consensus roots.
4. **Asymmetric Signatures (`secp256k1`):**
   - Uses Node.js OpenSSL `secp256k1` curve for key generation, message signing, and verification without third-party dependencies.
