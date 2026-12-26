import { DEFAULT_FACILITATOR_URL, DEFAULT_NETWORK, DEFAULT_USDC_BASE_SEPOLIA } from './x402.js';

export function buildWellKnownX402({
  name,
  version = '0.1.0',
  repo,
  routes = {},
  payTo = '0x0000000000000000000000000000000000000000',
  network = DEFAULT_NETWORK,
  asset = DEFAULT_USDC_BASE_SEPOLIA,
  facilitator = DEFAULT_FACILITATOR_URL,
  stripeCheckoutUrl = null
}) {
  const resources = Object.entries(routes).map(([routeKey, cfg]) => ({
    route: routeKey,
    description: cfg.description || 'Paid API endpoint',
    scheme: cfg.scheme || 'exact',
    network: cfg.network || network,
    asset: cfg.asset || asset,
    maxAmountRequired: String(cfg.maxAmountRequired || '2000'),
    priceDisplay: cfg.priceDisplay || '$0.002 USDC',
    payTo: cfg.payTo || payTo
  }));

  return {
    x402Version: 2,
    service: name,
    version,
    repo,
    facilitator,
    ownerConfigured: payTo !== '0x0000000000000000000000000000000000000000',
    rails: {
      x402: { enabled: true, network, asset, facilitator },
      stripe: {
        enabled: true,
        authHeaders: ['X-API-Key', 'Authorization: Bearer <key>'],
        checkoutUrl: stripeCheckoutUrl
      }
    },
    resources
  };
}
