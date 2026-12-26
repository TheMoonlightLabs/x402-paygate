---
name: x402-paygate
description: Add owner-ready x402 v2 HTTP-402 (/verify + /settle + PAYMENT-RESPONSE) and Stripe HMAC/API-key paid tiers plus /.well-known/x402 discovery to Cloudflare Workers.
---

# x402-paygate Skill

Use this skill when adding a paid `/batch` or CI endpoint to a Cloudflare Worker while keeping CLI and single-request endpoints free & MIT.

## Live Reference & Source
- **Repo:** `https://github.com/TheMoonlightLabs/x402-paygate`
- **Live Worker:** `https://an-sable-x402-paygate.moonlightlabs.workers.dev`
- **Discovery Manifest:** `GET https://an-sable-x402-paygate.moonlightlabs.workers.dev/.well-known/x402`

## Security Checklist (Mandatory)
1. **Always call `/settle` after `/verify`:** Never serve a paid x402 response on `/verify` alone (prevents replay/free-riding). Return `402` if `/settle` fails, and attach the base64 `PAYMENT-RESPONSE` header on success.
2. **Timing-safe API-key & HMAC comparison:** Always use constant-time byte comparison (`timingSafeEqual`) — never `===` — for `X-API-Key`, `Authorization: Bearer`, and `Stripe-Signature` (`v1`).
3. **Strict bounds & prototype-pollution guard:** Cap request bodies (`413 Payload Too Large`), cap `PAYMENT-SIGNATURE` headers at 16 KiB, and strip `__proto__`/`constructor`/`prototype` during JSON parsing.
4. **CORS headers:** Include `PAYMENT-SIGNATURE, X-API-Key, Authorization` in `Access-Control-Allow-Headers` and `PAYMENT-REQUIRED, PAYMENT-RESPONSE` in `Access-Control-Expose-Headers`.

## Owner Activation (Wrangler Secrets)
- `PAY_TO_ADDRESS`: EVM/Base USDC payout address (`0x...`)
- `X402_NETWORK`: `eip155:84532` (Base Sepolia) or `eip155:8453` (Base Mainnet)
- `X402_FACILITATOR_URL`: defaults to `https://x402.org/facilitator`
- `STRIPE_WEBHOOK_SECRET`: `whsec_...` for Stripe Checkout/subscription webhooks
- `<SERVICE>_API_KEYS`: comma-separated API keys for Stripe-billed customers
