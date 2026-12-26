/**
 * x402-paygate live Cloudflare Worker (self-contained ES module)
 * Repo: https://github.com/TheMoonlightLabs/x402-paygate
 */

const DEFAULT_FACILITATOR_URL = 'https://x402.org/facilitator';
const DEFAULT_NETWORK = 'eip155:84532';
const DEFAULT_USDC = '0x036CbD53842c5426634e7929541eC2318f3dCF7e';
const MAX_BODY_BYTES = 32 * 1024;
const MAX_SIG_HEADER_BYTES = 16 * 1024;
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-API-Key, PAYMENT-SIGNATURE, Stripe-Signature',
  'Access-Control-Expose-Headers': 'PAYMENT-REQUIRED, PAYMENT-RESPONSE',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer'
};

const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });

function timingSafeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const ba = encoder.encode(a);
  const bb = encoder.encode(b);
  let diff = ba.length ^ bb.length;
  const max = Math.max(ba.length, bb.length);
  for (let i = 0; i < max; i++) {
    diff |= (i < ba.length ? ba[i] : 0) ^ (i < bb.length ? bb[i] : 0);
  }
  return diff === 0;
}

async function hmacSha256Hex(secret, message) {
  const key = await crypto.subtle.importKey(
    'raw',
    encoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', key, encoder.encode(message)));
  return Array.from(sig, (b) => b.toString(16).padStart(2, '0')).join('');
}

function utf8ToBase64(str) {
  const bytes = encoder.encode(str);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function safeParseBase64Json(b64) {
  if (typeof b64 !== 'string' || b64.length === 0 || b64.length > MAX_SIG_HEADER_BYTES) {
    return { ok: false, error: 'Invalid or oversized PAYMENT-SIGNATURE header' };
  }
  try {
    const bin = atob(b64.trim());
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    const parsed = JSON.parse(decoder.decode(bytes), (k, v) => (FORBIDDEN_KEYS.has(k) ? undefined : v));
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return { ok: false, error: 'PAYMENT-SIGNATURE must decode to a JSON object' };
    }
    return { ok: true, payload: parsed };
  } catch (err) {
    return { ok: false, error: `Invalid PAYMENT-SIGNATURE: ${err.message}` };
  }
}

function jsonResp(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', ...CORS_HEADERS, ...extraHeaders }
  });
}

async function readBoundedText(request) {
  const cl = Number(request.headers.get('content-length') || 0);
  if (Number.isFinite(cl) && cl > MAX_BODY_BYTES) {
    return { ok: false, status: 413, error: `Payload exceeds ${MAX_BODY_BYTES} bytes` };
  }
  const text = await request.text();
  if (encoder.encode(text).length > MAX_BODY_BYTES) {
    return { ok: false, status: 413, error: `Payload exceeds ${MAX_BODY_BYTES} bytes` };
  }
  return { ok: true, text };
}

function buildManifest(env = {}) {
  const payTo = env.PAY_TO_ADDRESS || '0x0000000000000000000000000000000000000000';
  const network = env.X402_NETWORK || DEFAULT_NETWORK;
  const facilitator = env.X402_FACILITATOR_URL || DEFAULT_FACILITATOR_URL;
  return {
    x402Version: 2,
    service: 'x402-paygate',
    version: '0.1.0',
    repo: 'https://github.com/TheMoonlightLabs/x402-paygate',
    facilitator,
    ownerConfigured: payTo !== '0x0000000000000000000000000000000000000000',
    rails: {
      x402: { enabled: true, network, asset: DEFAULT_USDC, facilitator },
      stripe: { enabled: true, authHeaders: ['X-API-Key', 'Authorization: Bearer <key>'] }
    },
    resources: [
      {
        route: 'POST /api/demo/paid',
        description: 'Demo x402 v2 / Stripe API-key gated endpoint',
        scheme: 'exact',
        network,
        asset: DEFAULT_USDC,
        maxAmountRequired: '2000',
        priceDisplay: '$0.002 USDC',
        payTo
      }
    ]
  };
}

function buildOpenApi() {
  return {
    openapi: '3.1.0',
    info: {
      title: 'x402-paygate',
      version: '0.1.0',
      description: 'Zero-dependency x402 v2 HTTP-402 + Stripe HMAC/API-key payment-gating reference Worker.'
    },
    paths: {
      '/health': { get: { summary: 'Health & canonical repo metadata' } },
      '/.well-known/x402': { get: { summary: 'x402 v2 machine-readable pricing & rail discovery manifest' } },
      '/openapi.json': { get: { summary: 'OpenAPI 3.1 specification' } },
      '/api/demo/paid': { post: { summary: 'Paid demo endpoint returning HTTP 402 + PAYMENT-REQUIRED when unpaid' } },
      '/api/stripe/verify-webhook': { post: { summary: 'Verify a Stripe-Signature HMAC-SHA256 webhook header' } }
    }
  };
}

const HOME_HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>x402-paygate — Cloudflare Worker Payment-Gating Kit</title>
<style>
  body{font-family:system-ui,sans-serif;max-width:760px;margin:2rem auto;padding:0 1rem;line-height:1.5;color:#111;background:#fafafa}
  code,pre{background:#eee;padding:2px 6px;border-radius:4px;font-size:.9rem}
  pre{padding:12px;overflow:auto}
  .card{background:#fff;border:1px solid #ddd;border-radius:8px;padding:1rem;margin:1rem 0}
  button{background:#111;color:#fff;border:0;padding:8px 14px;border-radius:6px;cursor:pointer}
</style>
</head>
<body>
  <h1>x402-paygate</h1>
  <p>Zero-dependency <strong>x402 v2 (HTTP 402)</strong> + <strong>Stripe HMAC Webhook &amp; Timing-Safe API-Key</strong> payment-gating kit for Cloudflare Workers.</p>
  <div class="card">
    <h3>Live Endpoints</h3>
    <ul>
      <li><a href="/health">GET /health</a> — Canonical health &amp; repo metadata</li>
      <li><a href="/.well-known/x402">GET /.well-known/x402</a> — Machine-readable x402 v2 discovery manifest</li>
      <li><a href="/openapi.json">GET /openapi.json</a> — OpenAPI 3.1 schema</li>
      <li><code>POST /api/demo/paid</code> — Returns HTTP 402 + <code>PAYMENT-REQUIRED</code> header when unpaid</li>
      <li><code>POST /api/stripe/verify-webhook</code> — Live Stripe-Signature HMAC-SHA256 verifier</li>
    </ul>
    <button onclick="test402()">Test HTTP 402 Challenge</button>
    <pre id="out">Click to probe POST /api/demo/paid...</pre>
  </div>
  <p>Source: <a href="https://github.com/TheMoonlightLabs/x402-paygate">TheMoonlightLabs/x402-paygate</a> (MIT)</p>
<script>
async function test402(){
  const r = await fetch('/api/demo/paid',{method:'POST',headers:{'Content-Type':'application/json'},body:'{"ping":true}'});
  const hdr = r.headers.get('PAYMENT-REQUIRED');
  const txt = await r.text();
  document.getElementById('out').textContent = 'HTTP ' + r.status + '\\nPAYMENT-REQUIRED: ' + (hdr ? hdr.slice(0,80)+'...' : 'none') + '\\n\\n' + txt;
}
</script>
</body></html>`;

export async function handleRequest(request, env = {}, fetchImpl = globalThis.fetch) {
  const url = new URL(request.url);
  const path = url.pathname.replace(/\/+$/, '') || '/';

  if (request.method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }

  if (request.method === 'GET' && path === '/') {
    return new Response(HOME_HTML, {
      status: 200,
      headers: { 'Content-Type': 'text/html; charset=utf-8', ...CORS_HEADERS }
    });
  }

  if (request.method === 'GET' && path === '/health') {
    return jsonResp({
      ok: true,
      service: 'x402-paygate',
      version: '0.1.0',
      repo: 'https://github.com/TheMoonlightLabs/x402-paygate',
      rails: ['x402-v2', 'stripe-hmac-webhook', 'timing-safe-api-key']
    });
  }

  if (request.method === 'GET' && path === '/.well-known/x402') {
    return jsonResp(buildManifest(env), 200);
  }

  if (request.method === 'GET' && path === '/openapi.json') {
    return jsonResp(buildOpenApi(), 200);
  }

  if (request.method === 'POST' && path === '/api/stripe/verify-webhook') {
    const raw = await readBoundedText(request);
    if (!raw.ok) return jsonResp({ ok: false, error: raw.error }, raw.status);
    let body;
    try {
      body = JSON.parse(raw.text);
    } catch {
      return jsonResp({ ok: false, error: 'Invalid JSON body' }, 400);
    }
    const { payload, sigHeader, secret, toleranceSeconds = 300 } = body || {};
    if (typeof payload !== 'string' || typeof sigHeader !== 'string' || typeof secret !== 'string' || !secret) {
      return jsonResp({ ok: false, error: 'Required string fields: payload, sigHeader, secret' }, 400);
    }
    let timestamp = null;
    const v1Sigs = [];
    for (const part of sigHeader.split(',')) {
      const idx = part.indexOf('=');
      if (idx <= 0) continue;
      const k = part.slice(0, idx).trim();
      const v = part.slice(idx + 1).trim();
      if (k === 't') timestamp = Number(v);
      if (k === 'v1' && v) v1Sigs.push(v);
    }
    const now = Math.floor(Date.now() / 1000);
    if (!Number.isInteger(timestamp) || v1Sigs.length === 0) {
      return jsonResp({ ok: false, error: 'Malformed Stripe-Signature header' }, 400);
    }
    if (toleranceSeconds > 0 && Math.abs(now - timestamp) > toleranceSeconds) {
      return jsonResp({ ok: false, error: 'Timestamp outside replay window' }, 401);
    }
    const expected = await hmacSha256Hex(secret, `${timestamp}.${payload}`);
    const matched = v1Sigs.some((s) => timingSafeEqual(s.toLowerCase(), expected));
    return jsonResp({ ok: matched, verified: matched, timestamp }, matched ? 200 : 401);
  }

  if (request.method === 'POST' && path === '/api/demo/paid') {
    const raw = await readBoundedText(request);
    if (!raw.ok) return jsonResp({ ok: false, error: raw.error }, raw.status);

    // 1. Timing-safe API key check
    const keys = (env.PAYGATE_API_KEYS || '').split(',').map((k) => k.trim()).filter(Boolean);
    const apiKey = request.headers.get('x-api-key') ||
      (request.headers.get('authorization')?.startsWith('Bearer ') ? request.headers.get('authorization').slice(7).trim() : '');
    if (apiKey && keys.some((k) => timingSafeEqual(apiKey, k))) {
      return jsonResp({ ok: true, rail: 'api_key', message: 'Authorized via timing-safe API key' }, 200);
    }

    // 2. x402 v2 challenge & facilitator verification
    const payTo = env.PAY_TO_ADDRESS || '0x0000000000000000000000000000000000000000';
    const network = env.X402_NETWORK || DEFAULT_NETWORK;
    const facilitatorUrl = env.X402_FACILITATOR_URL || DEFAULT_FACILITATOR_URL;
    const requirement = {
      scheme: 'exact',
      network,
      asset: DEFAULT_USDC,
      payTo,
      maxAmountRequired: '2000',
      resource: url.toString(),
      description: 'Demo x402 v2 / Stripe API-key gated endpoint',
      maxTimeoutSeconds: 60
    };
    const challengeBody = { x402Version: 2, error: 'Payment Required', accepts: [requirement] };
    const headerValue = utf8ToBase64(JSON.stringify(challengeBody));

    const sigHdr = request.headers.get('payment-signature');
    if (sigHdr) {
      const parsed = safeParseBase64Json(sigHdr);
      if (!parsed.ok) {
        return jsonResp({ ...challengeBody, invalidReason: parsed.error }, 402, { 'PAYMENT-REQUIRED': headerValue });
      }
      try {
        const res = await fetchImpl(`${facilitatorUrl.replace(/\/+$/, '')}/verify`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ x402Version: 2, paymentPayload: parsed.payload, paymentRequirements: requirement })
        });
        const data = res.ok ? await res.json() : null;
        if (data?.isValid) {
          const sRes = await fetchImpl(`${facilitatorUrl.replace(/\/+$/, '')}/settle`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ x402Version: 2, paymentPayload: parsed.payload, paymentRequirements: requirement })
          });
          const sData = sRes.ok ? await sRes.json() : null;
          if (!sData?.success) {
            return jsonResp({ ...challengeBody, invalidReason: sData?.errorReason || 'Facilitator settlement failed' }, 402, { 'PAYMENT-REQUIRED': headerValue });
          }
          const paymentResponseHeader = utf8ToBase64(JSON.stringify({
            success: true,
            transaction: sData.transaction || null,
            network: sData.network || network
          }));
          return jsonResp(
            { ok: true, rail: 'x402', payer: data.payer || null, transaction: sData.transaction || null, message: 'Authorized & settled via x402 v2 facilitator' },
            200,
            { 'PAYMENT-RESPONSE': paymentResponseHeader }
          );
        }
        return jsonResp({ ...challengeBody, invalidReason: data?.invalidReason || 'Facilitator rejected payment' }, 402, { 'PAYMENT-REQUIRED': headerValue });
      } catch (err) {
        return jsonResp({ ...challengeBody, invalidReason: `Facilitator unreachable: ${err.message}` }, 402, { 'PAYMENT-REQUIRED': headerValue });
      }
    }

    return jsonResp(
      { ...challengeBody, discovery: '/.well-known/x402' },
      402,
      { 'PAYMENT-REQUIRED': headerValue }
    );
  }

  return jsonResp({ ok: false, error: 'Not found' }, 404);
}

export default {
  async fetch(request, env) {
    return handleRequest(request, env);
  }
};
