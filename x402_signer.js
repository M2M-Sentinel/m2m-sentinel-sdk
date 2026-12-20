'use strict';

/**
 * Facilitator-Independent Headless x402 Signer Client.
 *
 * Implements automated HTTP 402 challenge negotiation and EIP-712 / EIP-3009
 * transfer authorization signing directly on Base mainnet (chainId: 8453).
 * Zero browser or UI wallet dependencies — pure headless operation for autonomous agents.
 *
 * Every field that decides where money goes (network, asset, recipient,
 * scheme, amount, validity window) is checked against local constants before
 * anything is signed. A missing or malformed field is a refusal, never a
 * default: an unreadable challenge must not become a signed authorization.
 */

const https = require('https');
const http = require('http');
const crypto = require('crypto');

const BASE_USDC_CONTRACT = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
const BASE_CHAIN_ID = 8453;
const BASE_NETWORK = 'eip155:8453';
const EXPECTED_PAYOUT_RECIPIENT = '0x6d6c398390cfb88f1cd42715b84906a0bd6652aa';
const DEFAULT_MAX_PRICE_USD = 0.05; // 5 cents maximum per autonomous request
const EIP712_TOKEN_NAME = 'USD Coin';
const EIP712_TOKEN_VERSION = '2';
// Bounds for a challenge-supplied authorization window. A hostile or buggy
// server must not obtain a long-lived authorization it can settle later.
const MIN_TIMEOUT_SECONDS = 1;
const MAX_TIMEOUT_SECONDS = 300;
const DEFAULT_TIMEOUT_SECONDS = 120;
const V2_SCHEMES = new Set(['exact']);
const LEGACY_SCHEMES = new Set(['exact', 'eip3009']);
const LEGACY_NETWORKS = new Set([BASE_NETWORK, 'base', 'base-mainnet']);
const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const LOOPBACK_HOSTNAMES = new Set(['localhost', '127.0.0.1', '[::1]']);

function parsePaymentHeader(value) {
  if (!value) return null;
  if (typeof value === 'object') return value;
  try { return JSON.parse(value); } catch (_) {}
  try {
    const normalized = String(value).replace(/-/g, '+').replace(/_/g, '/');
    const padded = normalized + '='.repeat((4 - normalized.length % 4) % 4);
    return JSON.parse(Buffer.from(padded, 'base64').toString('utf8'));
  } catch (_) {
    return null;
  }
}

function parsePriceToUnits(priceStr, decimals = 6) {
  if (typeof priceStr === 'number') return BigInt(Math.round(priceStr * 10 ** decimals));
  const clean = String(priceStr).replace(/[^0-9.]/g, '');
  const [whole, fraction = ''] = clean.split('.');
  const paddedFraction = (fraction + '0'.repeat(decimals)).slice(0, decimals);
  return BigInt(whole || '0') * BigInt(10 ** decimals) + BigInt(paddedFraction);
}

function policyError(message) {
  return new Error(`[x402 Security Policy] ${message}`);
}

function isRecord(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function requireAddress(value, label) {
  if (typeof value !== 'string' || !ADDRESS_RE.test(value)) {
    throw policyError(`Refusing to sign: the challenge ${label} is missing or malformed.`);
  }
  return value;
}

function parseTimeoutSeconds(value) {
  if (value === undefined || value === null) return null;
  const parsed = typeof value === 'number' ? value
    : (typeof value === 'string' && /^\d+$/.test(value.trim()) ? Number(value.trim()) : NaN);
  if (!Number.isSafeInteger(parsed) || parsed < MIN_TIMEOUT_SECONDS || parsed > MAX_TIMEOUT_SECONDS) {
    throw policyError(`Refusing to sign: maxTimeoutSeconds (${String(value)}) must be an integer between ${MIN_TIMEOUT_SECONDS} and ${MAX_TIMEOUT_SECONDS}.`);
  }
  return parsed;
}

/**
 * Validate a challenge against the local constants and return the offer to
 * pay, its amount in base units and the bounded authorization window.
 */
function evaluateChallenge(challenge, maxAmountUnits, maxPriceUsd) {
  if (!isRecord(challenge)) throw policyError('Refusing to sign: the payment challenge must be an object.');
  // x402 v2 nests the offer under `accepts` and is identified by its presence.
  const isV2 = Array.isArray(challenge.accepts) && challenge.accepts.length > 0;
  const offer = isV2 ? challenge.accepts[0] : challenge;
  if (!isRecord(offer)) throw policyError('Refusing to sign: the payment offer must be an object.');

  // Scheme
  const scheme = offer.scheme;
  if (typeof scheme !== 'string' || !(isV2 ? V2_SCHEMES : LEGACY_SCHEMES).has(scheme)) {
    throw policyError(`Refusing to sign for unsupported or missing scheme: ${String(scheme)}.`);
  }

  // Network. v2 states it as CAIP-2; the legacy flat shape may use chainId.
  if (isV2) {
    if (offer.network !== BASE_NETWORK) {
      throw policyError(`Refusing to sign on unverified network chainId: ${String(offer.network)}. Autonomous signer strictly requires Base Mainnet (8453).`);
    }
  } else {
    const network = offer.network;
    const chainId = offer.chainId;
    if (network === undefined && chainId === undefined) {
      throw policyError('Refusing to sign on unverified network chainId: the challenge names no network. Autonomous signer strictly requires Base Mainnet (8453).');
    }
    if (network !== undefined && !(typeof network === 'string' && LEGACY_NETWORKS.has(network))) {
      throw policyError(`Refusing to sign on unverified network chainId: ${String(network)}. Autonomous signer strictly requires Base Mainnet (8453).`);
    }
    if (chainId !== undefined && Number(chainId) !== BASE_CHAIN_ID) {
      throw policyError(`Refusing to sign on unverified network chainId: ${String(chainId)}. Autonomous signer strictly requires Base Mainnet (8453).`);
    }
  }

  // Asset. v2 carries the token address in `asset`; the legacy shape carries a
  // symbol there and the address in `assetContract`.
  const assetValue = isV2
    ? offer.asset
    : (offer.assetContract !== undefined ? offer.assetContract : offer.asset);
  if (typeof assetValue !== 'string' || !ADDRESS_RE.test(assetValue)) {
    throw policyError('Refusing to sign for unapproved asset: the challenge asset contract is missing or malformed.');
  }
  if (assetValue.toLowerCase() !== BASE_USDC_CONTRACT.toLowerCase()) {
    throw policyError(`Refusing to sign for unapproved asset: ${assetValue}. Autonomous signer strictly requires Base USDC (${BASE_USDC_CONTRACT}).`);
  }

  // Recipient.
  const payTo = requireAddress(isV2 ? offer.payTo : (offer.payTo !== undefined ? offer.payTo : offer.recipient), 'recipient (payTo)');
  if (payTo.toLowerCase() !== EXPECTED_PAYOUT_RECIPIENT.toLowerCase()) {
    throw policyError(`Refusing to sign for unexpected recipient: ${payTo}. Autonomous signer strictly requires ${EXPECTED_PAYOUT_RECIPIENT}.`);
  }

  // EIP-712 domain hints, when present, must name the token we sign for.
  if (offer.extra !== undefined && offer.extra !== null && !isRecord(offer.extra)) {
    throw policyError('Refusing to sign: the challenge extra field is malformed.');
  }
  const offeredTokenName = (offer.extra && offer.extra.name) || offer.tokenName;
  const offeredTokenVersion = (offer.extra && offer.extra.version) || offer.tokenVersion;
  if (offeredTokenName !== undefined && offeredTokenName !== EIP712_TOKEN_NAME) {
    throw policyError(`Refusing to sign for unexpected tokenName: ${offeredTokenName}. Expected ${EIP712_TOKEN_NAME}.`);
  }
  if (offeredTokenVersion !== undefined && String(offeredTokenVersion) !== EIP712_TOKEN_VERSION) {
    throw policyError(`Refusing to sign for unexpected tokenVersion: ${offeredTokenVersion}. Expected ${EIP712_TOKEN_VERSION}.`);
  }

  // Amount. Never invent a price: a guessed amount produces an authorization
  // the server refuses, which is indistinguishable from a rejected payment.
  // v2 states base units ("20000"); the flat shape may state a price ("$0.005").
  const rawAmount = offer.amount ?? offer.maxAmountRequired ?? offer.amountUnits ?? offer.price;
  let requestedAmountUnits = null;
  if (typeof rawAmount === 'number' && Number.isSafeInteger(rawAmount) && rawAmount > 0) {
    requestedAmountUnits = String(rawAmount);
  } else if (typeof rawAmount === 'string' && /^\d+$/.test(rawAmount.trim())) {
    requestedAmountUnits = rawAmount.trim();
  } else if (!isV2 && typeof rawAmount === 'string' && /^\$?\d*\.?\d+$/.test(rawAmount.trim())) {
    requestedAmountUnits = parsePriceToUnits(rawAmount, 6).toString();
  }
  if (!requestedAmountUnits || BigInt(requestedAmountUnits) <= 0n) {
    throw new Error('[x402] The challenge carried no readable amount. Refusing to guess a price.');
  }
  if (BigInt(requestedAmountUnits) > maxAmountUnits) {
    throw policyError(`Requested amount (${requestedAmountUnits} units) exceeds local client authorized price ceiling (${maxAmountUnits.toString()} units / $${maxPriceUsd}).`);
  }

  const timeoutSeconds = parseTimeoutSeconds(offer.maxTimeoutSeconds);
  return {
    isV2,
    offer,
    amountUnits: requestedAmountUnits,
    timeoutSeconds: timeoutSeconds === null
      ? (isV2 ? DEFAULT_TIMEOUT_SECONDS : MAX_TIMEOUT_SECONDS)
      : timeoutSeconds
  };
}

function hex32(value, label) {
  let text;
  if (typeof value === 'bigint') text = value.toString(16);
  else if (typeof value === 'string') text = value.startsWith('0x') || value.startsWith('0X') ? value.slice(2) : value;
  else throw new Error(`[x402] Wallet returned a malformed signature ${label}.`);
  if (!/^[0-9a-fA-F]{1,64}$/.test(text)) throw new Error(`[x402] Wallet returned a malformed signature ${label}.`);
  return text.padStart(64, '0').toLowerCase();
}

/**
 * Normalize any wallet signature shape (65-byte hex string, ethers Signature,
 * viem `{ r, s, v | yParity }`) into canonical r/s/v with v in {27, 28} and a
 * zero-padded 65-byte serialization.
 */
function normalizeSignature(signature) {
  let r;
  let s;
  let v;
  if (typeof signature === 'string') {
    const clean = signature.startsWith('0x') || signature.startsWith('0X') ? signature.slice(2) : signature;
    if (!/^[0-9a-fA-F]{130}$/.test(clean)) {
      throw new Error('[x402] Wallet returned a malformed signature; expected 65 bytes of hex.');
    }
    r = clean.slice(0, 64).toLowerCase();
    s = clean.slice(64, 128).toLowerCase();
    v = parseInt(clean.slice(128, 130), 16);
  } else if (isRecord(signature)) {
    if (typeof signature.serialized === 'string') return normalizeSignature(signature.serialized);
    r = hex32(signature.r, 'r');
    s = hex32(signature.s, 's');
    if (signature.v !== undefined && signature.v !== null) v = Number(signature.v);
    else if (signature.yParity !== undefined && signature.yParity !== null) v = Number(signature.yParity);
    else throw new Error('[x402] Wallet returned a signature without a recovery id.');
  } else {
    throw new Error('[x402] Wallet returned no signature.');
  }
  if (v === 0 || v === 1) v += 27;
  if (v !== 27 && v !== 28) throw new Error(`[x402] Wallet returned an unsupported signature recovery id: ${v}.`);
  return { r: `0x${r}`, s: `0x${s}`, v, serialized: `0x${r}${s}${v.toString(16).padStart(2, '0')}` };
}

function isViemStyleSigner(wallet, signerKind) {
  if (signerKind === 'viem') return true;
  if (signerKind === 'ethers') return false;
  // ethers: signTypedData(domain, types, value). viem WalletClient and
  // LocalAccount: signTypedData({ domain, types, primaryType, message }).
  return typeof wallet.signTypedData === 'function' && wallet.signTypedData.length <= 1;
}

async function resolveWalletAddress(wallet) {
  const address = typeof wallet.getAddress === 'function'
    ? await wallet.getAddress()
    : (wallet.address || (wallet.account && wallet.account.address));
  if (typeof address !== 'string' || !ADDRESS_RE.test(address)) {
    throw new Error('Signer wallet did not expose a valid 0x address');
  }
  return address;
}

function setHeader(headers, name, value) {
  const lower = name.toLowerCase();
  for (const key of Object.keys(headers)) {
    if (key.toLowerCase() === lower) delete headers[key];
  }
  headers[name] = value;
}

function hasHeader(headers, name) {
  const lower = name.toLowerCase();
  return Object.keys(headers).some((key) => key.toLowerCase() === lower);
}

class X402SignerClient {
  constructor(options = {}) {
    this.wallet = options.wallet || options.walletSigner || null;
    this.baseUrl = (options.baseUrl || 'https://api.m2msentinel.com').replace(/\/+$/, '');
    this.timeoutMs = Number(options.timeoutMs || 30000);
    this.expectedRecipient = EXPECTED_PAYOUT_RECIPIENT;
    this.maxPriceUsd = options.maxPriceUsd !== undefined ? Number(options.maxPriceUsd) : DEFAULT_MAX_PRICE_USD;
    this.maxAmountUnits = parsePriceToUnits(this.maxPriceUsd, 6);
    this.signerKind = options.signerKind === 'viem' || options.signerKind === 'ethers' ? options.signerKind : 'auto';
  }

  async signPaymentAuthorization(challenge = {}) {
    if (!this.wallet) {
      throw new Error('Signer wallet is required to sign x402 payment authorization');
    }

    // 1. IMMUTABLE LOCAL SECURITY CONSTANTS (Never challenge-controlled)
    const chainId = BASE_CHAIN_ID;
    const tokenContract = BASE_USDC_CONTRACT;
    const payTo = EXPECTED_PAYOUT_RECIPIENT;

    // 2. STRICT CHALLENGE INTEGRITY AND PRICE CEILING CHECKS
    const { isV2, offer, amountUnits, timeoutSeconds } = evaluateChallenge(challenge, this.maxAmountUnits, this.maxPriceUsd);

    const now = Math.floor(Date.now() / 1000);
    const validAfter = isV2 ? '0' : String(now - 60);
    const validBefore = String(now + timeoutSeconds);
    const nonce = '0x' + crypto.randomBytes(32).toString('hex');

    const domain = {
      name: EIP712_TOKEN_NAME,
      version: EIP712_TOKEN_VERSION,
      chainId,
      verifyingContract: tokenContract
    };

    const types = {
      TransferWithAuthorization: [
        { name: 'from', type: 'address' },
        { name: 'to', type: 'address' },
        { name: 'value', type: 'uint256' },
        { name: 'validAfter', type: 'uint256' },
        { name: 'validBefore', type: 'uint256' },
        { name: 'nonce', type: 'bytes32' }
      ]
    };

    const message = {
      from: await resolveWalletAddress(this.wallet),
      to: payTo,
      value: amountUnits,
      validAfter,
      validBefore,
      nonce
    };

    let rawSignature;
    if (typeof this.wallet.signTypedData === 'function' && isViemStyleSigner(this.wallet, this.signerKind)) {
      rawSignature = await this.wallet.signTypedData({
        ...(this.wallet.account && typeof this.wallet.account === 'object' ? { account: this.wallet.account } : {}),
        domain,
        types,
        primaryType: 'TransferWithAuthorization',
        message: {
          ...message,
          value: BigInt(message.value),
          validAfter: BigInt(message.validAfter),
          validBefore: BigInt(message.validBefore)
        }
      });
    } else if (typeof this.wallet.signTypedData === 'function') {
      rawSignature = await this.wallet.signTypedData(domain, types, message);
    } else if (typeof this.wallet._signTypedData === 'function') {
      rawSignature = await this.wallet._signTypedData(domain, types, message);
    } else if (typeof this.wallet.signTypedDataV4 === 'function') {
      rawSignature = await this.wallet.signTypedDataV4({ domain, types, message, primaryType: 'TransferWithAuthorization' });
    } else {
      throw new Error('Wallet does not implement EIP-712 signTypedData');
    }
    const signature = normalizeSignature(rawSignature);

    if (isV2) {
      // The canonical v2 envelope. `accepted` is the offer echoed back verbatim:
      // the server deep-equality matches it against its own requirements to learn
      // which offer is being paid. There is no top-level scheme/network in v2.
      // Optional fields are omitted rather than serialized as null/undefined.
      const envelope = { x402Version: 2 };
      if (challenge.resource !== undefined && challenge.resource !== null) envelope.resource = challenge.resource;
      envelope.accepted = offer;
      // Echo the server's advertised extensions back: the CDP Bazaar indexes a
      // resource from the bazaar extension carried by the settlement.
      if (challenge.extensions !== undefined && challenge.extensions !== null) envelope.extensions = challenge.extensions;
      envelope.payload = {
        authorization: {
          from: message.from,
          to: message.to,
          value: message.value,
          validAfter: message.validAfter,
          validBefore: message.validBefore,
          nonce: message.nonce
        },
        signature: signature.serialized
      };
      return envelope;
    }

    // Legacy flat envelope, for servers that do not advertise `accepts`.
    return {
      x402Version: 2,
      scheme: 'eip3009',
      network: BASE_NETWORK,
      token: tokenContract,
      authorization: {
        from: message.from,
        to: message.to,
        value: message.value,
        validAfter: Number(message.validAfter),
        validBefore: Number(message.validBefore),
        nonce: message.nonce,
        v: signature.v,
        r: signature.r,
        s: signature.s,
        signature: signature.serialized
      }
    };
  }

  /**
   * Resolve a request target and refuse anything outside the configured
   * baseUrl origin. Automatic payment signs whatever 402 the target returns, so
   * an arbitrary URL (or a redirect to one) must never reach the signer.
   */
  resolveRequestUrl(pathOrUrl) {
    let base;
    try {
      base = new URL(this.baseUrl);
    } catch (_) {
      throw policyError('The configured baseUrl is not a valid absolute URL.');
    }
    if (base.username || base.password) throw policyError('The configured baseUrl must not embed credentials.');
    const loopback = LOOPBACK_HOSTNAMES.has(base.hostname.toLowerCase());
    if (base.protocol !== 'https:' && !(base.protocol === 'http:' && loopback)) {
      throw policyError('Automatic payment requires an HTTPS baseUrl (plaintext HTTP is allowed only for loopback tests).');
    }
    if (typeof pathOrUrl !== 'string' || pathOrUrl.length === 0) {
      throw new TypeError('A request path is required');
    }
    let target;
    try {
      // Absolute and protocol-relative ("//host/...") targets resolve on their
      // own and are then origin-checked; a plain path is appended to baseUrl.
      target = /^[a-z][a-z0-9+.-]*:/i.test(pathOrUrl) || pathOrUrl.startsWith('//')
        ? new URL(pathOrUrl, base)
        : new URL(`${this.baseUrl}${pathOrUrl.startsWith('/') ? '' : '/'}${pathOrUrl}`);
    } catch (_) {
      throw new TypeError('The request path could not be parsed as a URL');
    }
    if (target.origin !== base.origin || target.username || target.password) {
      throw policyError(`Refusing to request ${target.origin}: automatic payment is limited to the configured baseUrl origin ${base.origin}.`);
    }
    return target;
  }

  async fetchWithAutoPayment(path, options = {}) {
    const url = this.resolveRequestUrl(path);
    const initialRes = await this._makeHttpRequest(url.href, options);

    if (initialRes.status !== 402) {
      return initialRes;
    }

    const challengeHeader = initialRes.headers['payment-required'] || initialRes.headers['x402-payment-required'] || initialRes.headers['www-authenticate'];
    let challenge = parsePaymentHeader(challengeHeader);
    if (!challenge && isRecord(initialRes.json)) {
      // Pass the whole PaymentRequired, not just accepts[0]: the signer needs
      // `resource` and must echo the offer back as `accepted`.
      challenge = Array.isArray(initialRes.json.accepts) ? initialRes.json : (initialRes.json.paymentRequired || null);
    }

    if (!challenge) {
      throw new Error('Received HTTP 402 Payment Required but could not parse payment challenge header');
    }

    const paymentPayload = await this.signPaymentAuthorization(challenge);
    const paymentHeaderValue = Buffer.from(JSON.stringify(paymentPayload), 'utf8').toString('base64');

    const headers = { ...(options.headers || {}) };
    setHeader(headers, 'PAYMENT-SIGNATURE', paymentHeaderValue);
    setHeader(headers, 'Accept', 'application/json');
    return this._makeHttpRequest(url.href, { ...options, headers });
  }

  _makeHttpRequest(urlStr, options = {}) {
    return new Promise((resolve, reject) => {
      let url;
      try {
        url = new URL(urlStr);
      } catch (_) {
        reject(new TypeError('The request URL could not be parsed'));
        return;
      }
      const isHttps = url.protocol === 'https:';
      const client = isHttps ? https : http;

      const headers = {
        'User-Agent': 'M2M-Sentinel-X402Signer/1.2.7',
        Accept: 'application/json',
        ...(options.headers || {})
      };
      let payload = null;
      if (options.body !== undefined && options.body !== null) {
        const isRaw = typeof options.body === 'string' || Buffer.isBuffer(options.body);
        payload = isRaw ? options.body : JSON.stringify(options.body);
        // A JSON body is always labelled as JSON so the server parses it.
        if (!isRaw || !hasHeader(headers, 'content-type')) setHeader(headers, 'Content-Type', 'application/json');
        setHeader(headers, 'Content-Length', String(Buffer.byteLength(payload)));
      }

      const reqOptions = {
        hostname: url.hostname.replace(/^\[|\]$/g, ''),
        port: url.port || (isHttps ? 443 : 80),
        path: url.pathname + url.search,
        method: options.method || 'GET',
        headers,
        timeout: options.timeoutMs || this.timeoutMs
      };

      const req = client.request(reqOptions, (res) => {
        // Equivalent of fetch(..., { redirect: 'error' }): a redirect is never
        // followed, so a payment can only ever be signed for the original origin.
        if (res.statusCode >= 300 && res.statusCode < 400) {
          res.resume();
          reject(new Error(`[x402] Refusing to follow an HTTP ${res.statusCode} redirect during automatic payment.`));
          return;
        }
        let rawData = '';
        res.setEncoding('utf8');
        res.on('data', (chunk) => { rawData += chunk; });
        res.on('end', () => {
          let json = null;
          try { json = JSON.parse(rawData); } catch (_) {}
          resolve({
            status: res.statusCode,
            headers: res.headers,
            text: rawData,
            json
          });
        });
      });

      req.on('error', (err) => reject(err));
      req.on('timeout', () => { req.destroy(); reject(new Error('Request timed out')); });

      if (payload !== null) req.write(payload);
      req.end();
    });
  }
}

module.exports = {
  X402SignerClient,
  x402SignerClient: (opts) => new X402SignerClient(opts),
  parsePaymentHeader,
  parsePriceToUnits,
  normalizeSignature,
  MAX_TIMEOUT_SECONDS,
  MIN_TIMEOUT_SECONDS
};
