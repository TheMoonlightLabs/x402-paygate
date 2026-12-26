import { utf8ToBase64, base64ToBytes, bytesToUtf8 } from './crypto.js';

export const DEFAULT_FACILITATOR_URL = 'https://x402.org/facilitator';
export const DEFAULT_NETWORK = 'eip155:84532'; // Base Sepolia testnet
export const DEFAULT_USDC_BASE_SEPOLIA = '0x036CbD53842c5426634e7929541eC2318f3dCF7e';
export const MAX_PAYMENT_HEADER_BYTES = 16 * 1024;

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export function safeJsonParse(raw) {
  return JSON.parse(raw, (key, value) => {
    if (FORBIDDEN_KEYS.has(key)) return undefined;
    return value;
  });
}

export function buildPaymentRequired({
  resource,
  description = 'Paid API endpoint',
  payTo = '0x0000000000000000000000000000000000000000',
  network = DEFAULT_NETWORK,
  asset = DEFAULT_USDC_BASE_SEPOLIA,
  maxAmountRequired = '2000', // 0.002 USDC (6 decimals)
  scheme = 'exact',
  maxTimeoutSeconds = 60,
  extra = {}
}) {
  const requirement = {
    scheme,
    network,
    asset,
    payTo,
    maxAmountRequired: String(maxAmountRequired),
    resource,
    description,
    maxTimeoutSeconds,
    extra
  };
  const body = {
    x402Version: 2,
    error: 'Payment Required',
    accepts: [requirement]
  };
  const headerValue = utf8ToBase64(JSON.stringify(body));
  return { body, requirement, headerValue };
}

export function parsePaymentSignature(headerValue) {
  if (typeof headerValue !== 'string' || headerValue.trim().length === 0) {
    return { ok: false, error: 'Missing PAYMENT-SIGNATURE header' };
  }
  if (headerValue.length > MAX_PAYMENT_HEADER_BYTES) {
    return { ok: false, error: `PAYMENT-SIGNATURE exceeds ${MAX_PAYMENT_HEADER_BYTES} bytes` };
  }
  try {
    const bytes = base64ToBytes(headerValue);
    const jsonText = bytesToUtf8(bytes);
    const payload = safeJsonParse(jsonText);
    if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
      return { ok: false, error: 'PAYMENT-SIGNATURE must decode to a JSON object' };
    }
    if (payload.x402Version !== 1 && payload.x402Version !== 2) {
      return { ok: false, error: 'Unsupported x402Version (expected 1 or 2)' };
    }
    if (typeof payload.scheme !== 'string' || typeof payload.network !== 'string') {
      return { ok: false, error: 'Missing required scheme or network in PAYMENT-SIGNATURE' };
    }
    if (!payload.payload || typeof payload.payload !== 'object') {
      return { ok: false, error: 'Missing payload object in PAYMENT-SIGNATURE' };
    }
    return { ok: true, payload };
  } catch (err) {
    return { ok: false, error: `Invalid PAYMENT-SIGNATURE: ${err.message}` };
  }
}

export async function verifyWithFacilitator({
  facilitatorUrl = DEFAULT_FACILITATOR_URL,
  paymentPayload,
  paymentRequirements,
  fetchImpl = globalThis.fetch
}) {
  const url = `${facilitatorUrl.replace(/\/+$/, '')}/verify`;
  try {
    const res = await fetchImpl(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({
        x402Version: paymentPayload.x402Version ?? 2,
        paymentPayload,
        paymentRequirements
      })
    });
    if (!res.ok) {
      return { isValid: false, invalidReason: `Facilitator HTTP ${res.status}`, payer: null };
    }
    const data = await res.json();
    return {
      isValid: Boolean(data?.isValid),
      invalidReason: data?.invalidReason ?? (data?.isValid ? null : 'Verification rejected'),
      payer: typeof data?.payer === 'string' ? data.payer : null
    };
  } catch (err) {
    return { isValid: false, invalidReason: `Facilitator unreachable: ${err.message}`, payer: null };
  }
}

export async function settleWithFacilitator({
  facilitatorUrl = DEFAULT_FACILITATOR_URL,
  paymentPayload,
  paymentRequirements,
  fetchImpl = globalThis.fetch
}) {
  const url = `${facilitatorUrl.replace(/\/+$/, '')}/settle`;
  try {
    const res = await fetchImpl(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({
        x402Version: paymentPayload.x402Version ?? 2,
        paymentPayload,
        paymentRequirements
      })
    });
    if (!res.ok) {
      return { success: false, transaction: null, network: paymentRequirements.network, errorReason: `Facilitator HTTP ${res.status}` };
    }
    const data = await res.json();
    return {
      success: Boolean(data?.success),
      transaction: typeof data?.transaction === 'string' ? data.transaction : null,
      network: typeof data?.network === 'string' ? data.network : paymentRequirements.network,
      errorReason: data?.errorReason ?? (data?.success ? null : 'Settlement failed')
    };
  } catch (err) {
    return { success: false, transaction: null, network: paymentRequirements.network, errorReason: `Facilitator unreachable: ${err.message}` };
  }
}
