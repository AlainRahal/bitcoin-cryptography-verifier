#!/usr/bin/env node
import {
  base58CheckDecode,
  computeMerkleRoot,
  generateSecp256k1KeyPair,
  hash160,
  hash256,
  signMessage,
  verifyMessage
} from './crypto.js';

const [, , command, ...args] = process.argv;

function printUsage() {
  console.log(`bitcoin-cryptography-verifier by Alain Rahal (https://alainrahal.github.io/)

Usage:
  node src/cli.js hash256 <text>
  node src/cli.js hash160 <text>
  node src/cli.js verify-address <base58check-address>
  node src/cli.js merkle <txid1> [txid2 ...]
  node src/cli.js demo-secp256k1 <message>`);
}

try {
  switch (command) {
    case 'hash256': {
      const input = args.join(' ');
      console.log(hash256(input).toString('hex'));
      break;
    }
    case 'hash160': {
      const input = args.join(' ');
      console.log(hash160(input).toString('hex'));
      break;
    }
    case 'verify-address': {
      const decoded = base58CheckDecode(args[0]);
      console.log(JSON.stringify({
        valid: true,
        version: decoded.version,
        payloadHex: decoded.payload.toString('hex')
      }, null, 2));
      break;
    }
    case 'merkle': {
      console.log(computeMerkleRoot(args));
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
