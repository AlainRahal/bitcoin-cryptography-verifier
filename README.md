# bitcoin-cryptography-verifier

**Zero-Dependency Bitcoin Protocol & Applied Cryptography Verification Toolkit (`node:crypto`)** — By **[Alain Rahal](https://alainrahal.github.io/)**

[Engineering Portfolio](https://alainrahal.github.io/projects/) · [Post-Quantum Research](https://alainrahal.github.io/articles/quantum-threats-and-bitcoin-post-quantum-security/) · [LinkedIn](https://www.linkedin.com/in/alain-rahal-it/)

---

## Overview

Understanding Bitcoin security means verifying the math directly—not trusting a block explorer or black-box SDK.

**`bitcoin-cryptography-verifier`** implements core Bitcoin encoding and consensus-verification primitives using Node.js's built-in `node:crypto` OpenSSL bindings (**zero third-party dependencies**): double-SHA-256 (`HASH256`), `HASH160`, constant-time `Base58Check`, **BIP-173 SegWit v0 (Bech32)** & **BIP-350 Taproot v1 (Bech32m)**, consensus SPV Merkle proofs verified against **Bitcoin Block `#100,000`**, and `secp256k1` ECDSA signing/verification.

---

## Measured Behavior

| Check | Result |
|---|---|
| Automated unit test suite (`node --test`) | **7 / 7 passing** (`CI Run #4`) |
| Mainnet & BIP test vectors | Genesis P2PKH, Block `#100,000` SPV Merkle proof, BIP-173 & BIP-350 |
| Malformed-input rejection | Enforces strict witness lengths (`20`/`32` bytes for v0, `32` for v1), version `0..16`, array proofs, `'left'|'right'` positions, and 64-char hex roots |
| External runtime dependencies | **0** (`node:crypto` only) |
| Edge cases & limitations | [DECISIONS.md](DECISIONS.md) |

---

## Capabilities

| Module | Behavior & Verification |
|---|---|
| `hash256()` / `hash160()` | Double-SHA-256 and `RIPEMD-160(SHA-256(x))` commitments |
| `Base58Check` | Constant-time `crypto.timingSafeEqual` 4-byte checksum verification (Genesis address tested) |
| `encodeSegwitAddress()` / `decodeSegwitAddress()` | Full BIP-173 Bech32 & BIP-350 Bech32m polymod codecs with strict witness-program length enforcement |
| `computeMerkleRoot()` / `verifyMerkleProof()` | Little-endian internal byte-order reversal, odd-leaf duplication, and strict malformed-proof rejection |
| `generateSecp256k1KeyPair()` / `signMessage()` / `verifyMessage()` | Native `secp256k1` ECDSA signing and tamper-detection verification |

---

## Design Boundaries
- **Educational & Verification Only:** Not intended for production hot-wallet custody or hardware-enclave signing. See [DECISIONS.md](DECISIONS.md).

## Quick Start

```bash
npm test
node src/cli.js verify-address bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4
node src/cli.js verify-address bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0
```

## Contributing
See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).
