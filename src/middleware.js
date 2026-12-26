import {
  DEFAULT_FACILITATOR_URL,
  DEFAULT_NETWORK,
  DEFAULT_USDC_BASE_SEPOLIA,
  buildPaymentRequired,
  parsePaymentSignature,
  verifyWithFacilitator,
  settleWithFacilitator
} from './x402.js';
import { utf8ToBase64 } from './crypto.js';
import { verifyApiKey } from './stripe.js';
import { buildWellKnownX402 } from './manifest.js';

const BASE_CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-API-Key, PAYMENT-SIGNATURE',
  'Access-Control-Expose-Headers': 'PAYMENT-REQUIRED, PAYMENT-RESPONSE',
  'X-Content-Type-Options': 'nosniff'
};

function jsonResp(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      ...BASE_CORS,
      ...extraHeaders
    }
  });
}

export function createPaygate({
  serviceName = 'x402-paygate',
  version = '0.1.0',
  repo = 'https://github.com/TheMoonlightLabs/x402-paygate',
  routes = {},
  payTo = '0x0000000000000000000000000000000000000000',
  network = DEFAULT_NETWORK,
  asset = DEFAULT_USDC_BASE_SEPOLIA,
  facilitatorUrl = DEFAULT_FACILITATOR_URL,
  apiKeys = [],
  stripeCheckoutUrl = null,
  maxBodyBytes = 65536,
  fetchImpl = globalThis.fetch
} = {}) {
  const manifest = buildWellKnownX402({
    name: serviceName,
    version,
    repo,
    routes,
    payTo,
    network,
    asset,
    facilitator: facilitatorUrl,
    stripeCheckoutUrl
  });

  async function handle(request, next) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, '') || '/';

    if (request.method === 'GET' && path === '/.well-known/x402') {
      return jsonResp(manifest, 200);
    }

    const contentLength = Number(request.headers.get('content-length') || 0);
    if (Number.isFinite(contentLength) && contentLength > maxBodyBytes) {
      return jsonResp({ ok: false, error: `Payload exceeds ${maxBodyBytes} byte limit` }, 413);
    }

    const routeKey = `${request.method.toUpperCase()} ${path}`;
    const routeCfg = routes[routeKey];
    if (!routeCfg) {
      return next(request, { paid: false, rail: 'free' });
    }

    // 1. Check Stripe / Owner API-Key rail (timing-safe)
    const keyCheck = verifyApiKey({
      authHeader: request.headers.get('authorization'),
      apiKeyHeader: request.headers.get('x-api-key'),
      validKeys: apiKeys
    });
    if (keyCheck.ok) {
      return next(request, { paid: true, rail: 'api_key' });
    }

    // 2. Check x402 v2 PAYMENT-SIGNATURE rail
    const challenge = buildPaymentRequired({
      resource: url.toString(),
      description: routeCfg.description || `Paid route ${routeKey}`,
      payTo: routeCfg.payTo || payTo,
      network: routeCfg.network || network,
      asset: routeCfg.asset || asset,
      maxAmountRequired: routeCfg.maxAmountRequired || '2000',
      scheme: routeCfg.scheme || 'exact'
    });

    const sigHeader = request.headers.get('payment-signature');
    if (sigHeader) {
      const parsed = parsePaymentSignature(sigHeader);
      if (!parsed.ok) {
        return jsonResp(
          { ...challenge.body, invalidReason: parsed.error },
          402,
          { 'PAYMENT-REQUIRED': challenge.headerValue }
        );
      }
      const verification = await verifyWithFacilitator({
        facilitatorUrl,
        paymentPayload: parsed.payload,
        paymentRequirements: challenge.requirement,
        fetchImpl
      });
      if (verification.isValid) {
        const settlement = await settleWithFacilitator({
          facilitatorUrl,
          paymentPayload: parsed.payload,
          paymentRequirements: challenge.requirement,
          fetchImpl
        });
        if (!settlement.success) {
          return jsonResp(
            { ...challenge.body, invalidReason: settlement.errorReason || 'Facilitator settlement failed' },
            402,
            { 'PAYMENT-REQUIRED': challenge.headerValue }
          );
        }
        const paymentResponseHeader = utf8ToBase64(JSON.stringify({
          success: true,
          transaction: settlement.transaction,
          network: settlement.network
        }));
        const downstream = await next(request, {
          paid: true,
          rail: 'x402',
          payer: verification.payer,
          transaction: settlement.transaction
        });
        const headers = new Headers(downstream.headers);
        headers.set('PAYMENT-RESPONSE', paymentResponseHeader);
        return new Response(downstream.body, { status: downstream.status, statusText: downstream.statusText, headers });
      }
      return jsonResp(
        { ...challenge.body, invalidReason: verification.invalidReason },
        402,
        { 'PAYMENT-REQUIRED': challenge.headerValue }
      );
    }

    // 3. Return HTTP 402 Payment Required with PAYMENT-REQUIRED header
    return jsonResp(
      {
        ...challenge.body,
        rails: {
          x402: 'Send PAYMENT-SIGNATURE header (base64 JSON x402 v2 payload)',
          stripe_api_key: 'Send X-API-Key or Authorization: Bearer <key>'
        },
        discovery: '/.well-known/x402'
      },
      402,
      { 'PAYMENT-REQUIRED': challenge.headerValue }
    );
  }

  return { handle, manifest };
}
