# bitcoin-cryptography-verifier

Zero-dependency educational Bitcoin cryptography toolkit written in ES Modules using Node.js built-in `node:crypto` primitives.

Built by **[Alain Rahal](https://alainrahal.github.io/)** ([LinkedIn](https://www.linkedin.com/in/alain-rahal-it/) · [GitHub](https://github.com/AlainRahal)).

## Features
- **`sha256` & `hash256`**: Single and Bitcoin double SHA-256 hashing.
- **`hash160`**: `RIPEMD-160(SHA-256(data))` key/script hashing.
- **`Base58Check`**: Versioned payload encoding and 4-byte `HASH256` checksum verification (tested against the Bitcoin Genesis address).
- **`computeMerkleRoot`**: Consensus-accurate Merkle root builder (little-endian internal txid order + odd-leaf duplication, verified against Bitcoin mainnet Block `#100000`).
- **`secp256k1` ECDSA Sign & Verify**: Key generation, signing, and verification using Node's native `secp256k1` curve.

## Usage

```bash
npm test
node src/cli.js verify-address 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa
node src/cli.js demo-secp256k1 "Don't trust, verify."
```

## License
MIT
