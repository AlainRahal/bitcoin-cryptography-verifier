#!/usr/bin/env node
import {
  base58CheckDecode,
  computeMerkleRoot,
  decodeSegwitAddress,
  generateMerkleProof,
  generateSecp256k1KeyPair,
  hash160,
  hash256,
  signMessage,
  verifyMerkleProof,
  verifyMessage
} from './crypto.js';

const [, , command, ...args] = process.argv;

function printUsage() {
  console.log(`bitcoin-cryptography-verifier by Alain Rahal (https://alainrahal.github.io/)

Usage:
  node src/cli.js hash256 <text>
  node src/cli.js hash160 <text>
  node src/cli.js verify-address <legacy-or-bech32-address>
  node src/cli.js merkle <txid1> [txid2 ...]
  node src/cli.js spv-proof <index> <txid1> <txid2> [txid3 ...]
  node src/cli.js demo-secp256k1 <message>`);
}

try {
  switch (command) {
    case 'hash256': {
      console.log(hash256(args.join(' ')).toString('hex'));
      break;
    }
    case 'hash160': {
      console.log(hash160(args.join(' ')).toString('hex'));
      break;
    }
    case 'verify-address': {
      const addr = args[0] || '';
      if (/^(bc1|tb1|bcrt1)/i.test(addr)) {
        const decoded = decodeSegwitAddress(addr);
        console.log(JSON.stringify({
          valid: true,
          encoding: decoded.spec,
          hrp: decoded.hrp,
          witnessVersion: decoded.version,
          programHex: decoded.program.toString('hex')
        }, null, 2));
      } else {
        const decoded = base58CheckDecode(addr);
        console.log(JSON.stringify({
          valid: true,
          encoding: 'base58check',
          version: decoded.version,
          payloadHex: decoded.payload.toString('hex')
        }, null, 2));
      }
      break;
    }
    case 'merkle': {
      console.log(computeMerkleRoot(args));
      break;
    }
    case 'spv-proof': {
      const idx = Number(args[0]);
      const txids = args.slice(1);
      const { rootHex, proof } = generateMerkleProof(txids, idx);
      console.log(JSON.stringify({
        txid: txids[idx],
        rootHex,
        verified: verifyMerkleProof(txids[idx], proof, rootHex),
        proof
      }, null, 2));
      break;
    }
    case 'demo-secp256k1': {
      const message = args.join(' ') || "Don't trust, verify.";
      const { publicKey, privateKey } = generateSecp256k1KeyPair();
      const sig = signMessage(privateKey, message);
      console.log(JSON.stringify({
        curve: 'secp256k1',
        message,
        signatureHex: sig,
        verified: verifyMessage(publicKey, message, sig)
      }, null, 2));
      break;
    }
    default:
      printUsage();
      process.exit(command ? 1 : 0);
  }
} catch (err) {
  console.error('Error:', err.message);
  process.exit(1);
}
