import crypto from 'node:crypto';

const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const BASE58_INDEX = new Map([...BASE58_ALPHABET].map((ch, idx) => [ch, BigInt(idx)]));

const BECH32_CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const BECH32_GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
const BECH32_CONST = 1;
const BECH32M_CONST = 0x2bc830a3;

/**
 * Compute single SHA-256 digest.
 * @param {Buffer|Uint8Array|string} data
 * @returns {Buffer}
 */
export function sha256(data) {
  return crypto.createHash('sha256').update(data).digest();
}

/**
 * Compute Bitcoin double SHA-256 (HASH256).
 * @param {Buffer|Uint8Array|string} data
 * @returns {Buffer}
 */
export function hash256(data) {
  return sha256(sha256(data));
}

/**
 * Compute Bitcoin HASH160: RIPEMD-160(SHA-256(data)).
 * @param {Buffer|Uint8Array|string} data
 * @returns {Buffer}
 */
export function hash160(data) {
  return crypto.createHash('ripemd160').update(sha256(data)).digest();
}

/**
 * Encode bytes to Base58 (preserving leading zero bytes as '1').
 * @param {Buffer|Uint8Array} buffer
 * @returns {string}
 */
export function base58Encode(buffer) {
  const bytes = Buffer.from(buffer);
  let value = 0n;
  for (const byte of bytes) {
    value = (value << 8n) + BigInt(byte);
  }

  let encoded = '';
  while (value > 0n) {
    const rem = Number(value % 58n);
    encoded = BASE58_ALPHABET[rem] + encoded;
    value /= 58n;
  }

  for (const byte of bytes) {
    if (byte === 0) encoded = '1' + encoded;
    else break;
  }
  return encoded;
}

/**
 * Decode a Base58 string back to a Buffer.
 * @param {string} str
 * @returns {Buffer}
 */
export function base58Decode(str) {
  if (typeof str !== 'string' || str.length === 0) {
    throw new Error('Base58 input must be a non-empty string.');
  }

  let value = 0n;
  for (const ch of str) {
    const digit = BASE58_INDEX.get(ch);
    if (digit === undefined) {
      throw new Error(`Invalid Base58 character: "${ch}"`);
    }
    value = value * 58n + digit;
  }

  const bytes = [];
  while (value > 0n) {
    bytes.push(Number(value & 0xffn));
    value >>= 8n;
  }
  bytes.reverse();

  let leadingZeros = 0;
  for (const ch of str) {
    if (ch === '1') leadingZeros++;
    else break;
  }
  return Buffer.concat([Buffer.alloc(leadingZeros, 0), Buffer.from(bytes)]);
}

/**
 * Encode versioned payload with a 4-byte HASH256 checksum (Base58Check).
 * @param {number} versionByte
 * @param {Buffer|Uint8Array} payload
 * @returns {string}
 */
export function base58CheckEncode(versionByte, payload) {
  const versioned = Buffer.concat([Buffer.from([versionByte & 0xff]), Buffer.from(payload)]);
  const checksum = hash256(versioned).subarray(0, 4);
  return base58Encode(Buffer.concat([versioned, checksum]));
}

/**
 * Decode and verify a Base58Check string (returns version byte and payload).
 * @param {string} address
 * @returns {{ version: number, payload: Buffer }}
 */
export function base58CheckDecode(address) {
  const raw = base58Decode(address);
  if (raw.length < 5) {
    throw new Error('Base58Check payload too short.');
  }
  const body = raw.subarray(0, -4);
  const checksum = raw.subarray(-4);
  const expected = hash256(body).subarray(0, 4);
  if (!crypto.timingSafeEqual(checksum, expected)) {
    throw new Error('Invalid Base58Check checksum.');
  }
  return { version: body[0], payload: body.subarray(1) };
}

function bech32Polymod(values) {
  let chk = 1;
  for (const v of values) {
    const top = chk >> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) {
      if ((top >> i) & 1) chk ^= BECH32_GEN[i];
    }
  }
  return chk;
}

function bech32HrpExpand(hrp) {
  const ret = [];
  for (let i = 0; i < hrp.length; i++) ret.push(hrp.charCodeAt(i) >> 5);
  ret.push(0);
  for (let i = 0; i < hrp.length; i++) ret.push(hrp.charCodeAt(i) & 31);
  return ret;
}

function convertBits(data, fromBits, toBits, pad) {
  let acc = 0;
  let bits = 0;
  const ret = [];
  const maxv = (1 << toBits) - 1;
  for (const value of data) {
    if (value < 0 || value >> fromBits !== 0) throw new Error('Invalid value in convertBits.');
    acc = (acc << fromBits) | value;
    bits += fromBits;
    while (bits >= toBits) {
      bits -= toBits;
      ret.push((acc >> bits) & maxv);
    }
  }
  if (pad) {
    if (bits > 0) ret.push((acc << (toBits - bits)) & maxv);
  } else if (bits >= fromBits || ((acc << (toBits - bits)) & maxv) !== 0) {
    throw new Error('Invalid padding bits in Bech32 data.');
  }
  return ret;
}

/**
 * Decode and verify a SegWit v0 (Bech32 / BIP-173) or Taproot v1+ (Bech32m / BIP-350) address.
 * @param {string} address
 * @returns {{ hrp: string, version: number, program: Buffer, spec: 'bech32'|'bech32m' }}
 */
export function decodeSegwitAddress(address) {
  if (typeof address !== 'string' || address.length < 8 || address.length > 90) {
    throw new Error('Invalid SegWit address length.');
  }
  const hasLower = address !== address.toUpperCase();
  const hasUpper = address !== address.toLowerCase();
  if (hasLower && hasUpper) {
    throw new Error('Mixed case is forbidden in Bech32/Bech32m addresses.');
  }

  const lower = address.toLowerCase();
  const pos = lower.lastIndexOf('1');
  if (pos < 1 || pos + 7 > lower.length) {
    throw new Error('Invalid Bech32 separator position.');
  }

  const hrp = lower.slice(0, pos);
  const dataPart = lower.slice(pos + 1);
  const words = [];
  for (const ch of dataPart) {
    const idx = BECH32_CHARSET.indexOf(ch);
    if (idx === -1) throw new Error(`Invalid Bech32 character: "${ch}"`);
    words.push(idx);
  }

  const polymod = bech32Polymod([...bech32HrpExpand(hrp), ...words]);
  let spec;
  if (polymod === BECH32_CONST) spec = 'bech32';
  else if (polymod === BECH32M_CONST) spec = 'bech32m';
  else throw new Error('Invalid Bech32/Bech32m checksum.');

  const version = words[0];
  if (version > 16) throw new Error('Invalid witness version.');
  if (version === 0 && spec !== 'bech32') throw new Error('Witness v0 must use Bech32.');
  if (version !== 0 && spec !== 'bech32m') throw new Error('Witness v1+ (Taproot) must use Bech32m.');

  const program = Buffer.from(convertBits(words.slice(1, -6), 5, 8, false));
  if (program.length < 2 || program.length > 40) throw new Error('Invalid witness program length.');
  if (version === 0 && program.length !== 20 && program.length !== 32) {
    throw new Error('Witness v0 program must be 20 or 32 bytes.');
  }
  if (version === 1 && program.length !== 32) {
    throw new Error('Taproot v1 witness program must be 32 bytes.');
  }

  return { hrp, version, program, spec };
}

/**
 * Encode a SegWit / Taproot witness program using Bech32 (v0) or Bech32m (v1+).
 * @param {string} hrp e.g. 'bc' or 'tb'
 * @param {number} version 0..16
 * @param {Buffer|Uint8Array} program
 * @returns {string}
 */
export function encodeSegwitAddress(hrp, version, program) {
  if (typeof hrp !== 'string' || hrp.length < 1 || hrp.length > 83 || !/^[a-z0-9]+$/.test(hrp)) {
    throw new Error('Invalid Bech32 HRP.');
  }
  if (!Number.isInteger(version) || version < 0 || version > 16) {
    throw new Error(`Invalid SegWit witness version: ${version}`);
  }
  const programBuf = Buffer.from(program);
  if (programBuf.length < 2 || programBuf.length > 40) {
    throw new Error(`Invalid witness program length: ${programBuf.length}`);
  }
  if (version === 0 && programBuf.length !== 20 && programBuf.length !== 32) {
    throw new Error(`Witness v0 requires 20-byte or 32-byte program, got ${programBuf.length}.`);
  }
  if (version === 1 && programBuf.length !== 32) {
    throw new Error(`Witness v1 (Taproot) requires 32-byte program, got ${programBuf.length}.`);
  }

  const specConst = version === 0 ? BECH32_CONST : BECH32M_CONST;
  const words = [version, ...convertBits([...programBuf], 8, 5, true)];
  const values = [...bech32HrpExpand(hrp), ...words, 0, 0, 0, 0, 0, 0];
  const polymod = bech32Polymod(values) ^ specConst;
  const checksumWords = [];
  for (let i = 0; i < 6; i++) {
    checksumWords.push((polymod >> (5 * (5 - i))) & 31);
  }
  return hrp + '1' + [...words, ...checksumWords].map((w) => BECH32_CHARSET[w]).join('');
}

function hexToReversedBuffer(hex) {
  if (!/^[0-9a-fA-F]{64}$/.test(hex)) {
    throw new Error(`Expected 64-char hex hash, received: ${hex}`);
  }
  return Buffer.from(hex, 'hex').reverse();
}

/**
 * Compute Bitcoin Merkle root from display-order (big-endian) transaction hashes.
 * @param {string[]} txidsHex
 * @returns {string} Big-endian Merkle root hex
 */
export function computeMerkleRoot(txidsHex) {
  if (!Array.isArray(txidsHex) || txidsHex.length === 0) {
    throw new Error('At least one transaction hash is required.');
  }

  let level = txidsHex.map(hexToReversedBuffer);
  while (level.length > 1) {
    if (level.length % 2 === 1) {
      level.push(level[level.length - 1]);
    }
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      next.push(hash256(Buffer.concat([level[i], level[i + 1]])));
    }
    level = next;
  }
  return Buffer.from(level[0]).reverse().toString('hex');
}

/**
 * Generate an SPV Merkle inclusion proof for a transaction at txIndex.
 * @param {string[]} txidsHex
 * @param {number} txIndex
 * @returns {{ rootHex: string, proof: Array<{ siblingHex: string, position: 'left'|'right' }> }}
 */
export function generateMerkleProof(txidsHex, txIndex) {
  if (!Array.isArray(txidsHex) || txIndex < 0 || txIndex >= txidsHex.length) {
    throw new Error('Invalid transaction index for Merkle proof.');
  }

  let level = txidsHex.map(hexToReversedBuffer);
  let idx = txIndex;
  const proof = [];

  while (level.length > 1) {
    if (level.length % 2 === 1) {
      level.push(level[level.length - 1]);
    }
    const isRight = idx % 2 === 1;
    const siblingIdx = isRight ? idx - 1 : idx + 1;
    proof.push({
      siblingHex: Buffer.from(level[siblingIdx]).reverse().toString('hex'),
      position: isRight ? 'left' : 'right'
    });

    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      next.push(hash256(Buffer.concat([level[i], level[i + 1]])));
    }
    level = next;
    idx = Math.floor(idx / 2);
  }

  return {
    rootHex: Buffer.from(level[0]).reverse().toString('hex'),
    proof
  };
}

/**
 * Verify an SPV Merkle inclusion proof against a known consensus Merkle root.
 * @param {string} txidHex
 * @param {Array<{ siblingHex: string, position: 'left'|'right' }>} proof
 * @param {string} expectedRootHex
 * @returns {boolean}
 */
export function verifyMerkleProof(txidHex, proof, expectedRootHex) {
  if (!Array.isArray(proof)) {
    throw new Error('Merkle proof must be an array of steps.');
  }
  if (typeof expectedRootHex !== 'string' || !/^[0-9a-fA-F]{64}$/.test(expectedRootHex)) {
    throw new Error(`Expected 64-char hex Merkle root, received: ${expectedRootHex}`);
  }

  let current = hexToReversedBuffer(txidHex);
  for (const step of proof) {
    if (!step || (step.position !== 'left' && step.position !== 'right')) {
      throw new Error(`Invalid Merkle proof step position: ${step?.position}`);
    }
    const sibling = hexToReversedBuffer(step.siblingHex);
    const pair = step.position === 'left'
      ? Buffer.concat([sibling, current])
      : Buffer.concat([current, sibling]);
    current = hash256(pair);
  }
  const computed = Buffer.from(current).reverse();
  const expected = Buffer.from(expectedRootHex, 'hex');
  return computed.length === expected.length && crypto.timingSafeEqual(computed, expected);
}

/**
 * Generate an ECDSA secp256k1 key pair (PEM format) for educational signing demos.
 * @returns {{ publicKey: string, privateKey: string }}
 */
export function generateSecp256k1KeyPair() {
  return crypto.generateKeyPairSync('ec', {
    namedCurve: 'secp256k1',
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
  });
}

/**
 * Sign a UTF-8 message using ECDSA (secp256k1 + SHA-256).
 * @param {string} privateKeyPem
 * @param {string} message
 * @returns {string} DER signature hex
 */
export function signMessage(privateKeyPem, message) {
  return crypto.sign('sha256', Buffer.from(message, 'utf8'), privateKeyPem).toString('hex');
}

/**
 * Verify a message signature against a secp256k1 public key.
 * @param {string} publicKeyPem
 * @param {string} message
 * @param {string} signatureHex
 * @returns {boolean}
 */
export function verifyMessage(publicKeyPem, message, signatureHex) {
  return crypto.verify(
    'sha256',
    Buffer.from(message, 'utf8'),
    publicKeyPem,
    Buffer.from(signatureHex, 'hex')
  );
}
