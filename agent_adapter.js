'use strict';

/**
 * Coinbase AgentKit Action Provider for M2M Sentinel.
 *
 * Exposes pre-transaction contract bytecode capability inspection, proxy resolution,
 * and market observations to autonomous Base agents using @coinbase/agentkit.
 *
 * This file is kept byte-identical with packages/agentkit-action-provider/index.js
 * (test/agentkit_provider.test.js enforces it), so the npm SDK and the standalone
 * AgentKit package never drift apart.
 */

const https = require('https');
const http = require('http');

const VERSION = '1.2.9';
const DEFAULT_BASE_URL = process.env.M2M_SENTINEL_BASE_URL || 'https://api.m2msentinel.com';
const DEFAULT_TIMEOUT_MS = Number(process.env.M2M_SENTINEL_TIMEOUT_MS || 30000);
const ADDRESS_PATTERN = /^0x[0-9a-fA-F]{40}$/;
// A single allowlisted ticker. "." is never accepted, so "..", "../status" and
// similar inputs cannot become a path segment upstream.
const SYMBOL_PATTERN = /^[A-Z0-9_-]{1,20}$/;
// M2M Sentinel observes Base Mainnet only. Base Sepolia (84532) is not served;
// claiming support would let an agent act on mainnet evidence for a testnet.
const SUPPORTED_NETWORK_IDS = new Set(['8453', 'base', 'base-mainnet', 'eip155:8453']);

function parseX402Header(value) {
  if (!value) return null;
  try { return JSON.parse(value); } catch (_) { /* try base64 */ }
  try {
    const normalized = String(value).replace(/-/g, '+').replace(/_/g, '/');
    const padded = normalized + '='.repeat((4 - normalized.length % 4) % 4);
    return JSON.parse(Buffer.from(padded, 'base64').toString('utf8'));
  } catch (_) {
    return null;
  }
}

function summarizeAuditResponse(body, requestedAddress) {
  const audit = body && body.audit ? body.audit : {};
  const proxy = audit.proxyResolution || {};
  const capabilities = Array.isArray(audit.verdict && audit.verdict.executableCapabilities)
    ? audit.verdict.executableCapabilities
    : (audit.dissection && Array.isArray(audit.dissection.capabilities)
        ? audit.dissection.capabilities
          .map((item) => typeof item === 'string' ? item : item && item.type)
          .filter(Boolean)
        : []);

  return {
    address: audit.address || requestedAddress,
    isContract: Boolean(audit.dissection && audit.dissection.isValidContract),
    isProxy: typeof proxy.isProxy === 'boolean' ? proxy.isProxy : null,
    proxyStatusKnown: typeof proxy.isProxy === 'boolean',
    proxyType: proxy.proxyType || (proxy.isProxy === false ? 'NONE' : 'UNKNOWN'),
    targetAddress: proxy.targetAddress || null,
    executableCapabilities: capabilities,
    reachability: audit.reachability || 'NOT_ESTABLISHED',
    trustLevel: audit.provenance && audit.provenance.trustLevel
      ? audit.provenance.trustLevel
      : 'NOT_REPORTED'
  };
}

/** x402 / rate-limit metadata from the upstream response, only when present. */
function paymentMetadata(res) {
  const metadata = {};
  if (res && res.paymentRequired) metadata.paymentRequired = res.paymentRequired;
  if (res && res.paymentResponse) metadata.paymentResponse = res.paymentResponse;
  if (res && res.retryAfter) metadata.retryAfter = res.retryAfter;
  return metadata;
}

function errorResult(res, fallbackMessage, status = 'ERROR') {
  return JSON.stringify({
    status,
    statusCode: res.statusCode,
    error: res.body && res.body.error ? res.body.error : 'API_ERROR',
    message: res.body && res.body.message ? res.body.message : fallbackMessage,
    ...paymentMetadata(res),
    notASafetyGuarantee: true
  });
}

function argsObject(args) {
  return args && typeof args === 'object' && !Array.isArray(args) ? args : {};
}

class M2MSentinelActionProvider {
  constructor(options = {}) {
    const config = argsObject(options);
    this.name = 'm2m_sentinel';
    this.actionProviderName = 'm2m_sentinel';
    this.version = VERSION;
    this.baseUrl = config.baseUrl || DEFAULT_BASE_URL;
    this.apiKey = config.apiKey || process.env.M2M_SENTINEL_API_KEY || '';
    this.timeoutMs = Number(config.timeoutMs || DEFAULT_TIMEOUT_MS);
  }

  supportsNetwork(network) {
    if (!network) return true;
    const protocolFamily = String(network.protocolFamily || 'evm').toLowerCase();
    if (protocolFamily !== 'evm') return false;
    const chainId = network.chainId === undefined || network.chainId === null || network.chainId === ''
      ? null
      : String(network.chainId).toLowerCase();
    const networkId = network.networkId ? String(network.networkId).toLowerCase() : null;
    if (chainId === null && networkId === null) return false;
    // When both are given, both must name Base Mainnet.
    return (chainId === null || SUPPORTED_NETWORK_IDS.has(chainId)) &&
      (networkId === null || SUPPORTED_NETWORK_IDS.has(networkId));
  }

  async _queryApi(endpointPath, options = {}) {
    let url;
    try {
      url = new URL(endpointPath, this.baseUrl);
    } catch (_) {
      throw new Error('The configured M2M Sentinel base URL is not a valid absolute URL');
    }
    const isHttps = url.protocol === 'https:';
    const transport = isHttps ? https : http;

    const headers = {
      Accept: 'application/json',
      'User-Agent': `M2MSentinel-AgentKit/${VERSION}`,
      ...options.headers
    };
    if (this.apiKey && !headers['x-api-key']) {
      headers['x-api-key'] = this.apiKey;
    }

    return new Promise((resolve, reject) => {
      const req = transport.request(url, {
        method: 'GET',
        headers,
        timeout: this.timeoutMs
      }, (res) => {
        let data = '';
        res.setEncoding('utf8');
        res.on('data', (chunk) => { data += chunk; });
        res.on('end', () => {
          let body = null;
          if (data) {
            try { body = JSON.parse(data); } catch (_) { body = { raw: data }; }
          }
          resolve({
            statusCode: res.statusCode,
            ok: res.statusCode >= 200 && res.statusCode < 300,
            body,
            paymentRequired: parseX402Header(res.headers['payment-required']),
            paymentResponse: parseX402Header(res.headers['payment-response']),
            retryAfter: res.headers['retry-after'] || null
          });
        });
      });

      req.on('timeout', () => req.destroy(new Error('M2M Sentinel request timed out')));
      req.on('error', reject);
      req.end();
    });
  }

  async auditContract(args = {}) {
    const input = argsObject(args);
    const address = String(input.address || input.contractAddress || '').trim();
    if (!ADDRESS_PATTERN.test(address)) {
      return JSON.stringify({
        status: 'ERROR',
        error: 'INVALID_ADDRESS',
        message: 'A valid 40-hex 0x-prefixed Base contract address is required.'
      });
    }

    const res = await this._queryApi(`/v1/audit/${encodeURIComponent(address)}`);
    if (!res.ok) return errorResult(res, 'Contract audit query failed');

    const observation = summarizeAuditResponse(res.body, address);
    return JSON.stringify({
      status: 'SUCCESS',
      data: res.body,
      notASafetyGuarantee: true,
      observation,
      observationSummary: `Contract ${observation.address}: isContract=${observation.isContract}, isProxy=${observation.isProxy ?? 'UNKNOWN'}, proxyTarget=${observation.targetAddress || 'UNRESOLVED'}, capabilities=${observation.executableCapabilities.join(',') || 'NONE_OBSERVED'}, reachability=${observation.reachability}`,
      ...paymentMetadata(res)
    });
  }

  async getGasMetrics(_args = {}) {
    const res = await this._queryApi('/v1/gas/fees');
    if (!res.ok) return errorResult(res, 'Failed to retrieve gas fees');
    return JSON.stringify(res.body);
  }

  async getTokenPrice(args = {}) {
    const input = argsObject(args);
    const symbol = String(input.symbol || input.tokenSymbol || '').trim().toUpperCase();
    if (!symbol) {
      return JSON.stringify({ status: 'ERROR', error: 'INVALID_SYMBOL', message: 'Token symbol is required (e.g. USDC, WETH)' });
    }
    if (!SYMBOL_PATTERN.test(symbol)) {
      return JSON.stringify({ status: 'ERROR', error: 'INVALID_SYMBOL', message: 'Token symbol must be a single allowlisted ticker (letters, digits, "_" or "-").' });
    }
    const res = await this._queryApi(`/v1/token/price/${encodeURIComponent(symbol)}`);
    if (!res.ok) return errorResult(res, `Failed to retrieve price for ${symbol}`);
    return JSON.stringify(res.body);
  }

  async getServiceStatus(_args = {}) {
    const res = await this._queryApi('/v1/status');
    if (!res.ok) return errorResult(res, 'Service status is unavailable', 'UNAVAILABLE');
    return JSON.stringify(res.body);
  }

  // The upstream route returns aggregate tracked-pool metrics; it accepts no
  // pair filter, so none is sent.
  async getDexLiquidity(_args = {}) {
    const res = await this._queryApi('/v1/dex/metrics');
    if (!res.ok) return errorResult(res, 'Failed to retrieve DEX liquidity');
    return JSON.stringify(res.body);
  }

  // The upstream route returns up to 50 recent signals; it accepts no limit.
  async getWhaleSignals(_args = {}) {
    const res = await this._queryApi('/v1/whales/signals');
    if (!res.ok) return errorResult(res, 'Failed to retrieve whale signals');
    return JSON.stringify(res.body);
  }

  getActions(_walletProvider) {
    return [
      {
        name: 'm2m_audit_contract',
        description: 'Inspect Base target contract bytecode capability observations, proxy implementation slots, and limitations before executing transactions. Returns factual evidence, not a safety guarantee.',
        schema: {
          type: 'object',
          properties: {
            address: {
              type: 'string',
              description: 'Target Base contract address (0x-prefixed 40-hex)'
            }
          },
          required: ['address']
        },
        invoke: (args) => this.auditContract(args)
      },
      {
        name: 'm2m_get_gas_metrics',
        description: 'Fetch current Base gas price in wei/gwei with RPC provenance. Read-only telemetry; does not authorize or submit transactions.',
        schema: {
          type: 'object',
          properties: {}
        },
        invoke: (args) => this.getGasMetrics(args)
      },
      {
        name: 'm2m_get_token_price',
        description: 'Fetch the median Base DEX spot price in USD across up to five deepest indexed pools for one allowlisted token symbol. No historical price series.',
        schema: {
          type: 'object',
          properties: {
            symbol: {
              type: 'string',
              description: 'Token symbol on Base (e.g. USDC, WETH)'
            }
          },
          required: ['symbol']
        },
        invoke: (args) => this.getTokenPrice(args)
      },
      {
        name: 'm2m_get_dex_liquidity',
        description: 'Fetch aggregate reserve, depth, and volume metrics across tracked Base DEX liquidity pools, plus the deepest pools with 24h price change, 1h volume, buy/sell counts and pair creation time; at most 30 pools per token from DexScreener, no individual pair filtering.',
        schema: {
          type: 'object',
          properties: {}
        },
        invoke: (args) => this.getDexLiquidity(args)
      },
      {
        name: 'm2m_get_whale_signals',
        description: 'Fetch up to 50 tracked recent high-value ERC-20 transfer signals on Base; no query parameter limit filtering.',
        schema: {
          type: 'object',
          properties: {}
        },
        invoke: (args) => this.getWhaleSignals(args)
      },
      {
        name: 'm2m_get_service_status',
        description: 'Check operational status of M2M Sentinel upstream verification rails.',
        schema: {
          type: 'object',
          properties: {}
        },
        invoke: (args) => this.getServiceStatus(args)
      }
    ];
  }
}

function m2mSentinelActionProvider(options = {}) {
  return new M2MSentinelActionProvider(options);
}

// Backward compatibility alias
class M2MSentinelAgentTool extends M2MSentinelActionProvider {}

module.exports = {
  M2MSentinelActionProvider,
  m2mSentinelActionProvider,
  M2MSentinelAgentTool,
  summarizeAuditResponse,
  VERSION
};
