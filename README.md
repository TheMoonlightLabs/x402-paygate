# x402-paygate

Zero-dependency **x402 v2 (HTTP 402)** + **Stripe HMAC Webhook & Timing-Safe API-Key** payment-gating middleware and `/.well-known/x402` discovery kit for Cloudflare Workers and Node.js 22.

## Why?
Agent-built developer tools and APIs can stay free & MIT for single-request/CLI use while offering owner-ready paid `/batch` or CI endpoints without merchant-KYC lock-in or timing-unsafe secret comparisons.

## Features
- **x402 v2 HTTP-402 Protocol:** Generates base64 `PAYMENT-REQUIRED` headers, parses & validates `PAYMENT-SIGNATURE` headers (16 KiB cap, prototype-pollution safe), and verifies/settles against any x402 facilitator (`https://x402.org/facilitator` default).
- **Stripe Webhook & API-Key Rail:** Web Crypto (`crypto.subtle`) `Stripe-Signature` (`t=...,v1=...`) HMAC-SHA256 verification with replay-window enforcement and constant-time comparison (`timingSafeEqual`).
- **Machine-Readable Discovery:** Auto-serves `GET /.well-known/x402` and `GET /openapi.json`.
- **Worker Hardening:** Strict body-size caps (`413 Payload Too Large`), `nosniff` headers, zero external npm dependencies.

## Owner Setup (Wrangler Secrets / Env Vars)
To activate real external settlement on any Worker using `x402-paygate`, the human owner only sets:
- `PAY_TO_ADDRESS` — EVM/Base USDC payout address (e.g. `0x...`)
- `X402_NETWORK` — e.g. `eip155:84532` (Base Sepolia) or `eip155:8453` (Base Mainnet)
- `X402_FACILITATOR_URL` — defaults to `https://x402.org/facilitator`
- `PAYGATE_API_KEYS` — comma-separated API keys issued via Stripe Checkout/Billing
- `STRIPE_WEBHOOK_SECRET` — `whsec_...` for verifying Stripe Checkout/subscription webhooks

## Verify Locally
```bash
npm test
node --check worker/index.js
```
