import crypto from 'node:crypto';

const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const BASE58_INDEX = new Map([...BASE58_ALPHABET].map((ch, idx) => [ch, BigInt(idx)]));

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

/**
 * Reverse byte order of a 32-byte hex string (display txid <-> internal little-endian).
 * @param {string} hex
 * @returns {Buffer}
 */
function hexToReversedBuffer(hex) {
  if (!/^[0-9a-fA-F]{64}$/.test(hex)) {
    throw new Error(`Expected 64-char hex hash, received: ${hex}`);
  }
  return Buffer.from(hex, 'hex').reverse();
}

/**
 * Compute Bitcoin Merkle root from display-order (big-endian) transaction hashes.
 * Matches Bitcoin Core consensus rules (little-endian internal hashes, odd-leaf duplication).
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
