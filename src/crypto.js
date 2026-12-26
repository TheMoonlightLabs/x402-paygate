const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });

/**
 * Convert a string or Uint8Array to a Uint8Array.
 * Returns null if input is neither.
 */
export function toBytes(input) {
  if (input instanceof Uint8Array) {
    return input;
  }
  if (typeof input === 'string') {
    return encoder.encode(input);
  }
  return null;
}

/**
 * Convert bytes to lowercase hexadecimal string.
 */
export function bytesToHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

/**
 * Encode bytes to standard Base64 without Node Buffer dependency.
 */
export function bytesToBase64(bytes) {
  const chunkSize = 0x8000;
  let binary = '';
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const chunk = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...chunk);
  }
  return btoa(binary);
}

/**
 * Encode a UTF-8 string to standard Base64.
 */
export function utf8ToBase64(str) {
  if (typeof str !== 'string') {
    throw new TypeError('utf8ToBase64 expects a string');
  }
  return bytesToBase64(encoder.encode(str));
}

/**
 * Strictly decode a standard Base64 string to Uint8Array.
 * Throws Error on malformed base64.
 */
export function base64ToBytes(b64) {
  if (typeof b64 !== 'string') {
    throw new TypeError('base64ToBytes expects a string');
  }
  const trimmed = b64.trim();
  if (trimmed.length === 0 || trimmed.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(trimmed)) {
    throw new Error('Invalid base64 encoding');
  }
  const binary = atob(trimmed);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

/**
 * Decode UTF-8 bytes strictly (rejects invalid UTF-8 sequences).
 */
export function bytesToUtf8(bytes) {
  return decoder.decode(bytes);
}

/**
 * Constant-time byte comparison safe for both strings and Uint8Arrays.
 * Avoids early-return timing leaks on both byte mismatch and length mismatch.
 */
export function timingSafeEqual(a, b) {
  const bytesA = toBytes(a);
  const bytesB = toBytes(b);
  if (!bytesA || !bytesB) {
    return false;
  }

  let diff = bytesA.length ^ bytesB.length;
  const maxLen = Math.max(bytesA.length, bytesB.length);
  for (let i = 0; i < maxLen; i += 1) {
    const byteA = i < bytesA.length ? bytesA[i] : 0;
    const byteB = i < bytesB.length ? bytesB[i] : 0;
    diff |= byteA ^ byteB;
  }
  return diff === 0;
}

/**
 * Compute HMAC-SHA256 lowercase hex digest using Web Crypto (crypto.subtle).
 */
export async function hmacSha256Hex(secret, message) {
  const keyBytes = toBytes(secret);
  const msgBytes = toBytes(message);
  if (!keyBytes || keyBytes.byteLength === 0) {
    throw new TypeError('hmacSha256Hex requires a non-empty string or Uint8Array secret');
  }
  if (!msgBytes) {
    throw new TypeError('hmacSha256Hex requires a string or Uint8Array message');
  }

  const cryptoKey = await globalThis.crypto.subtle.importKey(
    'raw',
    keyBytes,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sigBuffer = await globalThis.crypto.subtle.sign('HMAC', cryptoKey, msgBytes);
  return bytesToHex(new Uint8Array(sigBuffer));
}

/**
 * Compute SHA-256 lowercase hex digest using Web Crypto (crypto.subtle).
 */
export async function sha256Hex(input) {
  const bytes = toBytes(input);
  if (!bytes) {
    throw new TypeError('sha256Hex requires a string or Uint8Array input');
  }
  const digestBuffer = await globalThis.crypto.subtle.digest('SHA-256', bytes);
  return bytesToHex(new Uint8Array(digestBuffer));
}
