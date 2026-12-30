import test from 'node:test';
import assert from 'node:assert/strict';
import {
  base58CheckDecode,
  base58CheckEncode,
  computeMerkleRoot,
  decodeSegwitAddress,
  encodeSegwitAddress,
  generateMerkleProof,
  generateSecp256k1KeyPair,
  hash160,
  hash256,
  signMessage,
  verifyMerkleProof,
  verifyMessage
} from '../src/crypto.js';

test('hash256 matches Bitcoin Genesis coinbase txid (single-tx Merkle root)', () => {
  const genesisTxid = '4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b';
  assert.equal(computeMerkleRoot([genesisTxid]), genesisTxid);
});

test('computeMerkleRoot and SPV generateMerkleProof/verifyMerkleProof match Bitcoin Block #100000', () => {
  const txids = [
    '8c14f0db3df150123e6f3dbbf30f8b955a8249b62ac1d1ff16284aefa3d06d87',
    'fff2525b8931402dd09222c50775608f75787bd2b87e56995a7bdd30f79702c4',
    '6359f0868171b1d194cbee1af2f16ea598ae8fad666d9b012c8ed2b79a236ec4',
    'e9a66845e05d5abc0ad04ec80f774a7e585c6e8db975962d069a522137b80c1d'
  ];
  const expectedRoot = 'f3e94742aca4b5ef85488dc37c06c3282295ffec960994b2c0d5ac2a25a95766';
  assert.equal(computeMerkleRoot(txids), expectedRoot);

  const { rootHex, proof } = generateMerkleProof(txids, 2);
  assert.equal(rootHex, expectedRoot);
  assert.equal(verifyMerkleProof(txids[2], proof, expectedRoot), true);
  assert.equal(verifyMerkleProof(txids[1], proof, expectedRoot), false);
});

test('Base58Check encodes and verifies Satoshi Genesis P2PKH address checksum', () => {
  const decoded = base58CheckDecode('1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa');
  assert.equal(decoded.version, 0x00);
  assert.equal(decoded.payload.toString('hex'), '62e907b15cbf27d5425399ebf6f0fb50ebb88f18');
  assert.equal(base58CheckEncode(0x00, decoded.payload), '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa');
  assert.throws(() => base58CheckDecode('1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb'), /Invalid Base58Check checksum/);
});

test('decodeSegwitAddress & encodeSegwitAddress pass BIP-173 SegWit v0 and BIP-350 Taproot vectors', () => {
  // Official BIP-173 mainnet v0 P2WPKH vector
  const v0Addr = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4';
  const v0 = decodeSegwitAddress(v0Addr);
  assert.equal(v0.hrp, 'bc');
  assert.equal(v0.version, 0);
  assert.equal(v0.spec, 'bech32');
  assert.equal(v0.program.toString('hex'), '751e76e8199196d454941c45d1b3a323f1433bd6');
  assert.equal(encodeSegwitAddress('bc', 0, v0.program), v0Addr);

  // Official BIP-350 Taproot v1 vector
  const trAddr = 'bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0';
  const tr = decodeSegwitAddress(trAddr);
  assert.equal(tr.hrp, 'bc');
  assert.equal(tr.version, 1);
  assert.equal(tr.spec, 'bech32m');
  assert.equal(tr.program.length, 32);
  assert.equal(encodeSegwitAddress('bc', 1, tr.program), trAddr);

  // Corrupt one character ('0' -> '2') -> must reject Bech32m checksum
  assert.throws(() => decodeSegwitAddress('bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj2'), /checksum/);
  // Duplicate '1' separator -> must reject separator position
  assert.throws(() => decodeSegwitAddress('bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj1'), /separator/);
});

test('hash256 and hash160 compute expected digest lengths', () => {
  assert.equal(hash256('satoshi').length, 32);
  assert.equal(hash160('satoshi').length, 20);
});

test('ECDSA secp256k1 signMessage and verifyMessage validate authentic messages and reject tampering', () => {
  const { publicKey, privateKey } = generateSecp256k1KeyPair();
  const message = 'Verify block #100000 consensus rules';
  const signature = signMessage(privateKey, message);

  assert.equal(verifyMessage(publicKey, message, signature), true);
  assert.equal(verifyMessage(publicKey, message + '!', signature), false);
});

test('encodeSegwitAddress and verifyMerkleProof strictly reject malformed witness lengths and proof steps', () => {
  assert.throws(() => encodeSegwitAddress('bc', 0, Buffer.alloc(21)), /20-byte or 32-byte/);
  assert.throws(() => encodeSegwitAddress('bc', 1, Buffer.alloc(20)), /32-byte/);
  assert.throws(() => encodeSegwitAddress('bc', 17, Buffer.alloc(32)), /witness version/);

  const validHash = '00'.repeat(32);
  assert.throws(() => verifyMerkleProof(validHash, 'not-an-array', validHash), /array/);
  assert.throws(() => verifyMerkleProof(validHash, [{ position: 'center', siblingHex: validHash }], validHash), /step position/);
  assert.throws(() => verifyMerkleProof(validHash, [], 'bad-root'), /64-char hex/);
});


test('BIP-350 negative vectors reject mixed case, wrong HRP, and invalid checksums', () => {
  assert.throws(() => decodeSegwitAddress('BC1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0'));
  assert.throws(() => decodeSegwitAddress('bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj2'));
  assert.throws(() => encodeSegwitAddress('BC', 1, Buffer.alloc(32)), /Invalid Bech32 HRP/);
  assert.throws(() => encodeSegwitAddress('bc', 0, Buffer.alloc(19)), /20-byte or 32-byte/);
});

test('base58CheckDecode rejects excluded ambiguous Base58 characters (0, O, I, l)', () => {
  for (const ch of ['0', 'O', 'I', 'l']) {
    assert.throws(() => base58CheckDecode(`1A1zP1eP5QGefi2DMPTfTL5SLmv7Divf${ch}a`));
  }
});

test('decodeSegwitAddress rejects strings exceeding the 90-character Bech32 length limit', () => {
  const overlong = 'bc1p' + 'q'.repeat(90);
  assert.throws(() => decodeSegwitAddress(overlong));
});
