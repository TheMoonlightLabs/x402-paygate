import { hmacSha256Hex, timingSafeEqual } from './crypto.js';

/**
 * Verify a Stripe webhook signature (`Stripe-Signature: t=...,v1=...`)
 * using Web Crypto HMAC-SHA256, replay-window enforcement, and constant-time comparison.
 */
export async function verifyStripeWebhook({
  payload,
  sigHeader,
  secret,
  toleranceSeconds = 300,
  nowSeconds = Math.floor(Date.now() / 1000)
}) {
  if (typeof payload !== 'string') {
    return { ok: false, error: 'Webhook payload must be a raw string' };
  }
  if (typeof sigHeader !== 'string' || sigHeader.trim().length === 0) {
    return { ok: false, error: 'Missing Stripe-Signature header' };
  }
  if (typeof secret !== 'string' || secret.length === 0) {
    return { ok: false, error: 'Missing Stripe webhook secret' };
  }

  let timestamp = null;
  const v1Sigs = [];
  for (const part of sigHeader.split(',')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k === 't') timestamp = Number(v);
    if (k === 'v1' && v.length > 0) v1Sigs.push(v);
  }

  if (!Number.isInteger(timestamp) || timestamp <= 0) {
    return { ok: false, error: 'Invalid or missing timestamp in Stripe-Signature' };
  }
  if (v1Sigs.length === 0) {
    return { ok: false, error: 'Missing v1 signature in Stripe-Signature' };
  }
  if (toleranceSeconds > 0 && Math.abs(nowSeconds - timestamp) > toleranceSeconds) {
    return { ok: false, error: `Stripe webhook timestamp outside ${toleranceSeconds}s replay window` };
  }

  const expected = await hmacSha256Hex(secret, `${timestamp}.${payload}`);
  let matched = false;
  for (const sig of v1Sigs) {
    if (timingSafeEqual(sig.toLowerCase(), expected)) {
      matched = true;
    }
  }
  if (!matched) {
    return { ok: false, error: 'Stripe-Signature v1 mismatch' };
  }
  return { ok: true, timestamp };
}

/**
 * Constant-time API-key verification supporting `Authorization: Bearer <key>` or `X-API-Key: <key>`.
 */
export function verifyApiKey({ authHeader, apiKeyHeader, validKeys }) {
  const keys = Array.isArray(validKeys)
    ? validKeys.filter((k) => typeof k === 'string' && k.length > 0)
    : typeof validKeys === 'string'
      ? validKeys.split(',').map((k) => k.trim()).filter(Boolean)
      : [];

  if (keys.length === 0) {
    return { ok: false, matched: false, reason: 'No API keys configured' };
  }

  let candidate = '';
  if (typeof apiKeyHeader === 'string' && apiKeyHeader.trim().length > 0) {
    candidate = apiKeyHeader.trim();
  } else if (typeof authHeader === 'string' && authHeader.startsWith('Bearer ')) {
    candidate = authHeader.slice(7).trim();
  }

  if (!candidate) {
    return { ok: false, matched: false, reason: 'Missing API key' };
  }

  let matched = false;
  for (const key of keys) {
    if (timingSafeEqual(candidate, key)) {
      matched = true;
    }
  }
  return matched
    ? { ok: true, matched: true, reason: null }
    : { ok: false, matched: false, reason: 'Invalid API key' };
}
