# bitcoin-cryptography-verifier

Zero-dependency educational Bitcoin protocol & applied cryptography toolkit written in ES Modules using Node.js built-in `node:crypto` primitives.

Built by **[Alain Rahal](https://alainrahal.github.io/)** ([GitHub](https://github.com/AlainRahal) · [LinkedIn](https://www.linkedin.com/in/alain-rahal-it/)).

## Capabilities
- **`sha256`, `hash256`, `hash160`**: Bitcoin double-SHA-256 and `RIPEMD-160(SHA-256)` commitments.
- **`Base58Check`**: Constant-time 4-byte `HASH256` checksum verification (tested against the Satoshi Genesis address).
- **SegWit v0 & Taproot v1 (`BIP-173` / `BIP-350`)**: Complete Bech32 & Bech32m polymod encoder/decoder and witness-program length checks.
- **Consensus Merkle Trees & SPV Inclusion Proofs**: Little-endian internal byte conversion, odd-leaf duplication, `generateMerkleProof`, and `verifyMerkleProof` (verified against mainnet Block `#100,000`).
- **`secp256k1` ECDSA Sign & Verify**: Native elliptic-curve key generation, signing, and tamper detection.

## Usage

```bash
npm test
node src/cli.js verify-address bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4
node src/cli.js verify-address bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0
node src/cli.js demo-secp256k1 "Don't trust, verify."
```

## Documentation
- [Architecture & Cryptographic Design](ARCHITECTURE.md)
- [Security Policy](SECURITY.md)

## License
MIT
