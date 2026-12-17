// ADR-0006: ECDSA P-256 signed consent receipts via WebCrypto.
import { bytesToBase64, base64ToBytes } from './encoding.mjs';

const subtle = () => globalThis.crypto.subtle;

/**
 * Recursively canonicalize JSON values so nested objects preserve all keys in sorted order.
 */
export function canonicalizeValue(value) {
  if (value === null || typeof value !== 'object') {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => canonicalizeValue(item));
  }
  const sorted = Object.create(null);
  for (const key of Object.keys(value).sort()) {
    const entry = value[key];
    if (entry !== undefined) {
      sorted[key] = canonicalizeValue(entry);
    }
  }
  return sorted;
}

export function canonicalJson(payload) {
  return JSON.stringify(canonicalizeValue(payload));
}

export async function generateReceiptKeyPair() {
  return subtle().generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign', 'verify'],
  );
}

export async function signReceipt(privateKey, payload) {
  const canonical = canonicalJson(payload);
  const data = new TextEncoder().encode(canonical);
  const sig = await subtle().sign({ name: 'ECDSA', hash: 'SHA-256' }, privateKey, data);
  return {
    payload,
    alg: 'ES256',
    signature: bytesToBase64(sig),
  };
}

export async function verifyReceipt(publicKey, signedReceipt) {
  if (
    !signedReceipt ||
    typeof signedReceipt !== 'object' ||
    signedReceipt.alg !== 'ES256' ||
    typeof signedReceipt.signature !== 'string'
  ) {
    return false;
  }
  const canonical = canonicalJson(signedReceipt.payload);
  const data = new TextEncoder().encode(canonical);
  let sig;
  try {
    sig = base64ToBytes(signedReceipt.signature);
  } catch {
    // A malformed signature is simply not valid; don't throw at callers
    // that only expect a boolean answer.
    return false;
  }
  return subtle().verify({ name: 'ECDSA', hash: 'SHA-256' }, publicKey, sig, data);
}
