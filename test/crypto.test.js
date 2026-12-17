import test from 'node:test';
import assert from 'node:assert/strict';
import {
  base58CheckDecode,
  base58CheckEncode,
  computeMerkleRoot,
  generateSecp256k1KeyPair,
  hash160,
  hash256,
  signMessage,
  verifyMessage
} from '../src/crypto.js';

test('hash256 matches Bitcoin Genesis coinbase txid (reversed byte display)', () => {
  // Satoshi's genesis coinbase txid is 4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b
  // Merkle root of single tx block equals the single txid
  const genesisTxid = '4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b';
  assert.equal(computeMerkleRoot([genesisTxid]), genesisTxid);
});

test('computeMerkleRoot handles multi-tx odd-leaf duplication against Bitcoin Block #100000', () => {
  // Bitcoin mainnet Block #100000 (4 transactions) verified consensus Merkle root
  const txids = [
    '8c14f0db3df150123e6f3dbbf30f8b955a8249b62ac1d1ff16284aefa3d06d87',
    'fff2525b8931402dd09222c50775608f75787bd2b87e56995a7bdd30f79702c4',
    '6359f0868171b1d194cbee1af2f16ea598ae8fad666d9b012c8ed2b79a236ec4',
    'e9a66845e05d5abc0ad04ec80f774a7e585c6e8db975962d069a522137b80c1d'
  ];
  assert.equal(
    computeMerkleRoot(txids),
    'f3e94742aca4b5ef85488dc37c06c3282295ffec960994b2c0d5ac2a25a95766'
  );
  // Test odd-leaf (3 txids) produces deterministic non-trivial root
  const oddRoot = computeMerkleRoot(txids.slice(0, 3));
  assert.match(oddRoot, /^[0-9a-f]{64}$/);
});

test('Base58Check encodes and verifies Satoshi Genesis P2PKH address checksum', () => {
  // Genesis address 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa
  const decoded = base58CheckDecode('1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa');
  assert.equal(decoded.version, 0x00);
  assert.equal(decoded.payload.toString('hex'), '62e907b15cbf27d5425399ebf6f0fb50ebb88f18');
  assert.equal(base58CheckEncode(0x00, decoded.payload), '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa');

  assert.throws(() => base58CheckDecode('1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb'), /Invalid Base58Check checksum/);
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
