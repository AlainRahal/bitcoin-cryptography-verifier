# Architecture Decisions, Edge Cases & Known Limitations

## 1. Zero-Dependency `node:crypto` Primitives
- **Decision:** Built exclusively on Node.js built-in OpenSSL bindings (`node:crypto`) for SHA-256, RIPEMD-160, and `secp256k1` ECDSA.
- **Known Limitation:** Educational & verification toolkit only—not intended for production hot-wallet key custody or hardware-enclave signing (where constant-time C/WASM `libsecp256k1` and air-gapped hardware signers are required).

## 2. Cryptographic Edge Cases Explicitly Handled
- **Little-Endian Internal Byte Order (SPV Merkle Proofs):** Bitcoin transaction hashes (`txid`) are displayed in big-endian hex, whereas SHA-256 Merkle tree hashing operates on internal little-endian byte order. `computeMerkleRoot()` and `verifyMerkleProof()` reverse byte order on ingress and final output.
- **Odd-Leaf Duplication:** Per Bitcoin consensus, any Merkle tree level with an odd number of nodes duplicates the trailing hash before pairing (`CVE-2012-2459` awareness: callers must still validate unique txids at the block level).
- **Constant-Time Checksum Comparison:** `Base58Check` validation uses `crypto.timingSafeEqual` on the 4-byte `HASH256` checksum rather than string equality (`===`).
- **Bech32 vs. Bech32m (`BIP-173` vs. `BIP-350`):** Witness version `0` requires Bech32 constant `1` and strictly 20-byte (P2WPKH) or 32-byte (P2WSH) witness programs; witness version `1` (Taproot) requires Bech32m constant `0x2bc830a3` and a 32-byte x-only pubkey.
