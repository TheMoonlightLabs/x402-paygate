import test from 'node:test';
import assert from 'node:assert/strict';
import {
  timingSafeEqual,
  hmacSha256Hex,
  utf8ToBase64,
  buildPaymentRequired,
  parsePaymentSignature,
  verifyStripeWebhook,
  verifyApiKey,
  createPaygate
} from '../src/index.js';
import { handleRequest } from '../worker/index.js';

test('timingSafeEqual handles equal, unequal, and length-mismatched inputs', () => {
  assert.equal(timingSafeEqual('secret-key-123', 'secret-key-123'), true);
  assert.equal(timingSafeEqual('secret-key-123', 'secret-key-124'), false);
  assert.equal(timingSafeEqual('short', 'much-longer-string'), false);
  assert.equal(timingSafeEqual('', ''), true);
  assert.equal(timingSafeEqual(null, 'abc'), false);
});

test('verifyStripeWebhook accepts valid HMAC-SHA256 signature within replay window', async () => {
  const secret = 'whsec_test_12345';
  const payload = '{"id":"evt_1","type":"checkout.session.completed"}';
  const ts = 1700000000;
  const sig = await hmacSha256Hex(secret, `${ts}.${payload}`);
  const res = await verifyStripeWebhook({
    payload,
    sigHeader: `t=${ts},v1=${sig}`,
    secret,
    toleranceSeconds: 300,
    nowSeconds: ts + 10
  });
  assert.equal(res.ok, true);
  assert.equal(res.timestamp, ts);
});

test('verifyStripeWebhook rejects tampered signature and expired replay window', async () => {
  const secret = 'whsec_test_12345';
  const payload = '{"id":"evt_1"}';
  const ts = 1700000000;
  const sig = await hmacSha256Hex(secret, `${ts}.${payload}`);

  const tampered = await verifyStripeWebhook({
    payload: '{"id":"evt_2"}',
    sigHeader: `t=${ts},v1=${sig}`,
    secret,
    nowSeconds: ts + 5
  });
  assert.equal(tampered.ok, false);

  const expired = await verifyStripeWebhook({
    payload,
    sigHeader: `t=${ts},v1=${sig}`,
    secret,
    toleranceSeconds: 60,
    nowSeconds: ts + 120
  });
  assert.equal(expired.ok, false);
});

test('verifyApiKey supports X-API-Key and Bearer with timing-safe matching', () => {
  const keys = ['pk_live_abc', 'pk_live_xyz'];
  assert.equal(verifyApiKey({ apiKeyHeader: 'pk_live_abc', validKeys: keys }).ok, true);
  assert.equal(verifyApiKey({ authHeader: 'Bearer pk_live_xyz', validKeys: keys }).ok, true);
  assert.equal(verifyApiKey({ apiKeyHeader: 'pk_live_wrong', validKeys: keys }).ok, false);
});

test('parsePaymentSignature blocks prototype pollution and oversized headers', () => {
  const malicious = utf8ToBase64('{"x402Version":2,"scheme":"exact","network":"eip155:84532","payload":{"__proto__":{"polluted":true}}}');
  const parsed = parsePaymentSignature(malicious);
  assert.equal(parsed.ok, true);
  assert.equal(({}).polluted, undefined);
  assert.equal(Object.prototype.hasOwnProperty.call(parsed.payload.payload, '__proto__'), false);

  const huge = 'A'.repeat(20000);
  assert.equal(parsePaymentSignature(huge).ok, false);
});

test('createPaygate returns 402 with PAYMENT-REQUIRED header when unpaid and 200 with valid API key', async () => {
  const gate = createPaygate({
    serviceName: 'test-api',
    routes: { 'POST /batch': { description: 'Batch job', maxAmountRequired: '2000' } },
    apiKeys: ['sk_valid_1']
  });

  const unpaid = await gate.handle(
    new Request('https://example.com/batch', { method: 'POST', body: '{}' }),
    () => new Response('ok')
  );
  assert.equal(unpaid.status, 402);
  assert.ok(unpaid.headers.get('PAYMENT-REQUIRED'));

  const paid = await gate.handle(
    new Request('https://example.com/batch', {
      method: 'POST',
      headers: { 'X-API-Key': 'sk_valid_1' },
      body: '{}'
    }),
    (_req, ctx) => new Response(JSON.stringify(ctx), { status: 200 })
  );
  assert.equal(paid.status, 200);
  const ctx = await paid.json();
  assert.equal(ctx.rail, 'api_key');
});

test('createPaygate verifies AND settles x402 PAYMENT-SIGNATURE via facilitator (rejects unsettled replay)', async () => {
  const calls = [];
  const mockFetch = async (url) => {
    calls.push(url);
    if (url.endsWith('/verify')) {
      return new Response(JSON.stringify({ isValid: true, payer: '0xabc' }), { status: 200 });
    }
    if (url.endsWith('/settle')) {
      return new Response(JSON.stringify({ success: true, transaction: '0xtx999', network: 'eip155:84532' }), { status: 200 });
    }
    throw new Error('Unexpected URL');
  };
  const gate = createPaygate({
    routes: { 'POST /batch': { maxAmountRequired: '2000' } },
    fetchImpl: mockFetch
  });
  const sig = utf8ToBase64(JSON.stringify({ x402Version: 2, scheme: 'exact', network: 'eip155:84532', payload: { sig: '0x123' } }));
  const res = await gate.handle(
    new Request('https://example.com/batch', {
      method: 'POST',
      headers: { 'PAYMENT-SIGNATURE': sig },
      body: '{}'
    }),
    (_req, ctx) => new Response(JSON.stringify(ctx), { status: 200 })
  );
  assert.equal(res.status, 200);
  assert.ok(res.headers.get('PAYMENT-RESPONSE'));
  assert.equal(calls.length, 2);
  const ctx = await res.json();
  assert.equal(ctx.rail, 'x402');
  assert.equal(ctx.payer, '0xabc');
  assert.equal(ctx.transaction, '0xtx999');

  // If /settle fails (e.g. replayed nonce), must return 402
  const failSettleGate = createPaygate({
    routes: { 'POST /batch': { maxAmountRequired: '2000' } },
    fetchImpl: async (url) => url.endsWith('/verify')
      ? new Response(JSON.stringify({ isValid: true, payer: '0xabc' }), { status: 200 })
      : new Response(JSON.stringify({ success: false, errorReason: 'Nonce already settled' }), { status: 200 })
  });
  const replayRes = await failSettleGate.handle(
    new Request('https://example.com/batch', {
      method: 'POST',
      headers: { 'PAYMENT-SIGNATURE': sig },
      body: '{}'
    }),
    () => new Response('should-not-run', { status: 200 })
  );
  assert.equal(replayRes.status, 402);
});

test('createPaygate enforces maxBodyBytes with 413', async () => {
  const gate = createPaygate({ maxBodyBytes: 10 });
  const res = await gate.handle(
    new Request('https://example.com/free', {
      method: 'POST',
      headers: { 'Content-Length': '999' },
      body: 'x'.repeat(100)
    }),
    () => new Response('ok')
  );
  assert.equal(res.status, 413);
});

test('Worker serves /health, /.well-known/x402, /openapi.json, and 402 on /api/demo/paid', async () => {
  const health = await handleRequest(new Request('https://w.example/health'));
  assert.equal(health.status, 200);
  assert.equal((await health.json()).repo, 'https://github.com/TheMoonlightLabs/x402-paygate');

  const wellKnown = await handleRequest(new Request('https://w.example/.well-known/x402'));
  assert.equal(wellKnown.status, 200);
  assert.equal((await wellKnown.json()).x402Version, 2);

  const openapi = await handleRequest(new Request('https://w.example/openapi.json'));
  assert.equal(openapi.status, 200);
  assert.equal((await openapi.json()).openapi, '3.1.0');

  const demo402 = await handleRequest(new Request('https://w.example/api/demo/paid', { method: 'POST', body: '{}' }));
  assert.equal(demo402.status, 402);
  assert.ok(demo402.headers.get('PAYMENT-REQUIRED'));
});

test('Worker /api/demo/paid accepts valid API key via env.PAYGATE_API_KEYS', async () => {
  const res = await handleRequest(
    new Request('https://w.example/api/demo/paid', {
      method: 'POST',
      headers: { 'X-API-Key': 'demo-secret-key' },
      body: '{}'
    }),
    { PAYGATE_API_KEYS: 'demo-secret-key' }
  );
  assert.equal(res.status, 200);
  assert.equal((await res.json()).rail, 'api_key');
});
