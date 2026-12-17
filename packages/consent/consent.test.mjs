import test from 'node:test';
import assert from 'node:assert/strict';
import { encryptVault, decryptVault } from './vault.mjs';
import { generateReceiptKeyPair, signReceipt, verifyReceipt } from './receipts.mjs';
import { looksLikeNationalId } from './guard.mjs';
import { MockClaimProvider, computeDecisionAssurance } from './claims.mjs';
import { generateECDHKeyPair, encryptForRecipient, decryptFromSender } from './sharing.mjs';

test('vault AES-256-GCM encrypt/decrypt roundtrip and wrong-passphrase rejection', async () => {
  const profile = { dob: '2007-01-01', annual_family_income: 500000 };
  const env = await encryptVault('correct-horse-battery-staple', profile, 600_000);
  assert.equal(env.kdf, 'PBKDF2-HMAC-SHA256');
  const decoded = await decryptVault('correct-horse-battery-staple', env);
  assert.deepEqual(decoded, profile);
  await assert.rejects(() => decryptVault('wrong-passphrase', env));
});

test('ECDSA P-256 consent receipt sign and verify', async () => {
  const kp = await generateReceiptKeyPair();
  const receipt = await signReceipt(kp.privateKey, {
    purpose: 'eligibility-check',
    scope: ['dob', 'annual_family_income'],
    recipient: 'local-wasm',
    issued_at: '2026-12-02T00:00:00Z',
  });
  assert.equal(await verifyReceipt(kp.publicKey, receipt), true);
  const tampered = { ...receipt, payload: { ...receipt.payload, recipient: 'other' } };
  assert.equal(await verifyReceipt(kp.publicKey, tampered), false);
});

test('national identifier guard blocks SSN and Verhoeff-valid Aadhaar', () => {
  assert.equal(looksLikeNationalId('123-45-6789'), 'US_SSN');
  assert.equal(looksLikeNationalId('234123412346'), 'IN_AADHAAR');
  assert.equal(looksLikeNationalId('500000'), null);
});

test('MockClaimProvider verifies receipt and computeDecisionAssurance uses weakest provenance', async () => {
  const kp = await generateReceiptKeyPair();
  const receipt = await signReceipt(kp.privateKey, {
    purpose: 'income-verification',
    scope: ['annual_family_income'],
    recipient: 'mock',
    issued_at: '2026-12-02T00:00:00Z',
  });
  const provider = new MockClaimProvider();
  const claims = await provider.request(['annual_family_income'], receipt, kp.publicKey, { annual_family_income: 500000 });
  assert.equal(claims[0].provenance, 'issuer_verified');
  assert.equal(computeDecisionAssurance(['issuer_verified', 'issuer_verified']), 'verified');
  assert.equal(computeDecisionAssurance(['issuer_verified', 'self_declared']), 'self_declared');
});

test('ECDH P-256 + AES-GCM recipient-bound receipt sharing', async () => {
  const sender = await generateECDHKeyPair();
  const recipient = await generateECDHKeyPair();
  const receipt = { purpose: 'share', scope: ['dob'], recipient: 'ngo-1' };
  const env = await encryptForRecipient(sender.privateKey, recipient.publicKey, receipt);
  const dec = await decryptFromSender(recipient.privateKey, sender.publicKey, env);
  assert.deepEqual(dec, receipt);
  await assert.rejects(
    () => decryptFromSender(recipient.privateKey, sender.publicKey, { ...env, alg: 'AES-128-CBC' }),
    /Unsupported sharing envelope algorithm/,
  );
});

test('nested receipt payloads preserve canonical keys and detect nested tampering', async () => {
  const kp = await generateReceiptKeyPair();
  const payload = {
    purpose: 'eligibility-check',
    recipient: 'local-wasm',
    evidence: {
      scheme: 'pm-scholarship',
      nested: { zKey: 10, aKey: 'valid' },
      tags: ['income', 'residency'],
    },
    issued_at: '2026-12-09T00:00:00Z',
  };
  const receipt = await signReceipt(kp.privateKey, payload);
  assert.equal(await verifyReceipt(kp.publicKey, receipt), true);

  // Reordered nested object keys must still verify
  const reordered = {
    ...receipt,
    payload: {
      ...payload,
      evidence: {
        tags: ['income', 'residency'],
        nested: { aKey: 'valid', zKey: 10 },
        scheme: 'pm-scholarship',
      },
    },
  };
  assert.equal(await verifyReceipt(kp.publicKey, reordered), true);

  // Tampering a nested field must fail verification
  const tampered = {
    ...receipt,
    payload: {
      ...payload,
      evidence: {
        ...payload.evidence,
        nested: { zKey: 99, aKey: 'valid' },
      },
    },
  };
  assert.equal(await verifyReceipt(kp.publicKey, tampered), false);
});

test('vault, receipts, and sharing execute without global Buffer', async () => {
  const originalBuffer = globalThis.Buffer;
  globalThis.Buffer = undefined;
  try {
    const profile = { dob: '2007-01-01', meta: { verified: true } };
    const vaultEnv = await encryptVault('buffer-free-passphrase', profile, 600_000);
    assert.deepEqual(await decryptVault('buffer-free-passphrase', vaultEnv), profile);

    const kp = await generateReceiptKeyPair();
    const signed = await signReceipt(kp.privateKey, { purpose: 'browser-test', nested: { ok: true } });
    assert.equal(await verifyReceipt(kp.publicKey, signed), true);

    const sender = await generateECDHKeyPair();
    const recipient = await generateECDHKeyPair();
    const sharedEnv = await encryptForRecipient(sender.privateKey, recipient.publicKey, signed);
    assert.deepEqual(await decryptFromSender(recipient.privateKey, sender.publicKey, sharedEnv), signed);
  } finally {
    globalThis.Buffer = originalBuffer;
  }
});

test('receipts preserve own __proto__ properties in canonical signature', async () => {
  const kp = await generateReceiptKeyPair();
  const payload = JSON.parse('{"__proto__":{"purpose":"allowed"},"purpose":"x"}');
  const receipt = await signReceipt(kp.privateKey, payload);
  assert.equal(await verifyReceipt(kp.publicKey, receipt), true);

  const tampered = {
    ...receipt,
    payload: JSON.parse('{"__proto__":{"purpose":"tampered"},"purpose":"x"}'),
  };
  assert.equal(await verifyReceipt(kp.publicKey, tampered), false);
});

test('verifyReceipt returns false on a malformed base64 signature instead of throwing', async () => {
  const kp = await generateReceiptKeyPair();
  const receipt = await signReceipt(kp.privateKey, { scope: ['dob'], issued_at: '2026-12-02T00:00:00Z' });
  assert.equal(await verifyReceipt(kp.publicKey, { ...receipt, signature: '!!!not-base64!!!' }), false);
});

test('MockClaimProvider rejects expired receipts and out-of-scope fields', async () => {
  const kp = await generateReceiptKeyPair();
  const provider = new MockClaimProvider();
  const expired = await signReceipt(kp.privateKey, {
    scope: ['annual_family_income'],
    issued_at: '2020-01-01T00:00:00Z',
    expires_at: '2020-06-01T00:00:00Z',
  });
  await assert.rejects(
    () => provider.request(['annual_family_income'], expired, kp.publicKey, {}),
    /expired/,
  );
  const receipt = await signReceipt(kp.privateKey, {
    scope: ['annual_family_income'],
    issued_at: '2026-12-02T00:00:00Z',
    expires_at: '2999-01-01T00:00:00Z',
  });
  await assert.rejects(
    () => provider.request(['bank_account'], receipt, kp.publicKey, {}),
    /outside consent scope/,
  );
});

test('national identifier guard ignores 9-digit numbers SSA never issues', () => {
  for (const s of ['000123456', '666123456', '900123456', '123006789', '123450000']) {
    assert.equal(looksLikeNationalId(s), null, s);
  }
  assert.equal(looksLikeNationalId('123456789'), 'US_SSN');
});
