export const BASE_USDC_CONTRACT = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
export const BASE_CHAIN_ID = 8453;
export const BASE_NETWORK = 'eip155:8453';
export const EXPECTED_PAYOUT_RECIPIENT = '0x6d6c398390cfb88f1cd42715b84906a0bd6652aa';
export const DEFAULT_MAX_PRICE_USD = 0.05;
/** Bounds for a challenge-supplied authorization window, in seconds. */
export const MIN_TIMEOUT_SECONDS = 1;
export const MAX_TIMEOUT_SECONDS = 300;
const DEFAULT_TIMEOUT_SECONDS = 120;
const EIP712_TOKEN_NAME = 'USD Coin';
const EIP712_TOKEN_VERSION = '2';
const V2_SCHEMES = new Set(['exact']);
const LEGACY_SCHEMES = new Set(['exact', 'eip3009']);
const LEGACY_NETWORKS = new Set([BASE_NETWORK, 'base', 'base-mainnet']);
const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const LOOPBACK_HOSTNAMES = new Set(['localhost', '127.0.0.1', '[::1]']);

export interface X402SignerClientOptions {
  wallet?: any;
  walletSigner?: any;
  baseUrl?: string;
  timeoutMs?: number;
  expectedRecipient?: string;
  maxPriceUsd?: number;
  /** Force the signTypedData calling convention; detected from the wallet by default. */
  signerKind?: 'auto' | 'viem' | 'ethers';
}

export interface X402PaymentChallenge {
  x402Version?: number;
  scheme?: string;
  tokenName?: string;
  tokenVersion?: string;
  assetContract?: string;
  chainId?: number | string;
  payTo?: string;
  recipient?: string;
  amountUnits?: string;
  maxAmountRequired?: string;
  /** x402 v2 nests the offer here. Its presence selects the v2 envelope. */
  accepts?: any[];
  resource?: any;
  asset?: string;
  network?: string;
  extra?: { name?: string; version?: string };
  maxTimeoutSeconds?: number;
  amount?: string;
  price?: string;
  [key: string]: any;
}

/** The canonical x402 v2 payment payload. */
export interface X402SignedAuthorizationV2 {
  x402Version: 2;
  resource?: any;
  /** The server's advertised extensions, echoed back. The CDP Bazaar indexes a
   *  resource from the bazaar extension carried by the settlement. */
  extensions?: any;
  /** The chosen offer echoed back verbatim. The server deep-equality matches
   *  this against its own requirements to learn which offer is being paid. */
  accepted: any;
  payload: {
    authorization: {
      from: string;
      to: string;
      value: string;
      validAfter: string;
      validBefore: string;
      nonce: string;
    };
    signature: string;
  };
}

export type X402SignedPayload = X402SignedAuthorization | X402SignedAuthorizationV2;

export interface X402SignedAuthorization {
  x402Version: number;
  scheme: string;
  network: string;
  token: string;
  assetContract: string;
  authorization: {
    from: string;
    to: string;
    value: string;
    validAfter: number;
    validBefore: number;
    nonce: string;
    v: number;
    r: string;
    s: string;
    signature: string;
  };
}

export interface NormalizedSignature {
  r: string;
  s: string;
  v: number;
  serialized: string;
}

export function parsePriceToUnits(priceStr: string | number, decimals: number = 6): bigint {
  if (typeof priceStr === 'number') return BigInt(Math.round(priceStr * 10 ** decimals));
  const clean = String(priceStr).replace(/[^0-9.]/g, '');
  const [whole, fraction = ''] = clean.split('.');
  const paddedFraction = (fraction + '0'.repeat(decimals)).slice(0, decimals);
  return BigInt(whole || '0') * BigInt(10 ** decimals) + BigInt(paddedFraction);
}

function decodeBase64Utf8(value: string): string {
  if (typeof Buffer !== 'undefined') return Buffer.from(value, 'base64').toString('utf8');
  const binary = atob(value);
  const bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0));
  return new TextDecoder().decode(bytes);
}

/** UTF-8 safe base64. `btoa` alone throws on any non-Latin-1 character. */
export function encodeBase64Utf8(value: string): string {
  if (typeof Buffer !== 'undefined') return Buffer.from(value, 'utf8').toString('base64');
  const bytes = new TextEncoder().encode(value);
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

export function parsePaymentHeader(value: string | null): any {
  if (!value) return null;
  try {
    return JSON.parse(value);
  } catch {
    try {
      const normalized = value.replace(/-/g, '+').replace(/_/g, '/');
      const padded = normalized + '='.repeat((4 - normalized.length % 4) % 4);
      return JSON.parse(decodeBase64Utf8(padded));
    } catch {
      return null;
    }
  }
}

function policyError(message: string): Error {
  return new Error(`[x402 Security Policy] ${message}`);
}

function isRecord(value: unknown): value is Record<string, any> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function parseTimeoutSeconds(value: unknown): number | null {
  if (value === undefined || value === null) return null;
  const parsed = typeof value === 'number' ? value
    : (typeof value === 'string' && /^\d+$/.test(value.trim()) ? Number(value.trim()) : NaN);
  if (!Number.isSafeInteger(parsed) || parsed < MIN_TIMEOUT_SECONDS || parsed > MAX_TIMEOUT_SECONDS) {
    throw policyError(`Refusing to sign: maxTimeoutSeconds (${String(value)}) must be an integer between ${MIN_TIMEOUT_SECONDS} and ${MAX_TIMEOUT_SECONDS}.`);
  }
  return parsed;
}

interface EvaluatedChallenge {
  isV2: boolean;
  offer: Record<string, any>;
  amountUnits: string;
  timeoutSeconds: number;
}

function evaluateChallenge(challenge: unknown, maxAmountUnits: bigint, maxPriceUsd: number): EvaluatedChallenge {
  if (!isRecord(challenge)) throw policyError('Refusing to sign: the payment challenge must be an object.');
  const isV2 = Array.isArray(challenge.accepts) && challenge.accepts.length > 0;
  const offer: unknown = isV2 ? challenge.accepts[0] : challenge;
  if (!isRecord(offer)) throw policyError('Refusing to sign: the payment offer must be an object.');

  const scheme = offer.scheme;
  if (typeof scheme !== 'string' || !(isV2 ? V2_SCHEMES : LEGACY_SCHEMES).has(scheme)) {
    throw policyError(`Refusing to sign for unsupported or missing scheme: ${String(scheme)}.`);
  }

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

  const assetValue = isV2 ? offer.asset : (offer.assetContract !== undefined ? offer.assetContract : offer.asset);
  if (typeof assetValue !== 'string' || !ADDRESS_RE.test(assetValue)) {
    throw policyError('Refusing to sign for unapproved asset: the challenge asset contract is missing or malformed.');
  }
  if (assetValue.toLowerCase() !== BASE_USDC_CONTRACT.toLowerCase()) {
    throw policyError(`Refusing to sign for unapproved asset: ${assetValue}. Autonomous signer strictly requires Base USDC (${BASE_USDC_CONTRACT}).`);
  }

  const payTo = isV2 ? offer.payTo : (offer.payTo !== undefined ? offer.payTo : offer.recipient);
  if (typeof payTo !== 'string' || !ADDRESS_RE.test(payTo)) {
    throw policyError('Refusing to sign: the challenge recipient (payTo) is missing or malformed.');
  }
  if (payTo.toLowerCase() !== EXPECTED_PAYOUT_RECIPIENT.toLowerCase()) {
    throw policyError(`Refusing to sign for unexpected recipient: ${payTo}. Autonomous signer strictly requires ${EXPECTED_PAYOUT_RECIPIENT}.`);
  }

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

  // Never invent a price. A guessed amount produces an authorization the
  // server refuses, which is indistinguishable from a rejected payment.
  const rawAmount = offer.amount ?? offer.maxAmountRequired ?? offer.amountUnits ?? offer.price;
  let requestedAmountUnits: string | null = null;
  if (typeof rawAmount === 'number' && Number.isSafeInteger(rawAmount) && rawAmount > 0) {
    requestedAmountUnits = String(rawAmount);
  } else if (typeof rawAmount === 'string' && /^[0-9]+$/.test(rawAmount.trim())) {
    requestedAmountUnits = rawAmount.trim();
  } else if (!isV2 && typeof rawAmount === 'string' && /^\$?\d*\.?\d+$/.test(rawAmount.trim())) {
    requestedAmountUnits = parsePriceToUnits(rawAmount, 6).toString();
  }
  if (!requestedAmountUnits || BigInt(requestedAmountUnits) <= BigInt(0)) {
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
    timeoutSeconds: timeoutSeconds === null ? (isV2 ? DEFAULT_TIMEOUT_SECONDS : MAX_TIMEOUT_SECONDS) : timeoutSeconds
  };
}

function hex32(value: unknown, label: string): string {
  let text: string;
  if (typeof value === 'bigint') text = value.toString(16);
  else if (typeof value === 'string') text = /^0x/i.test(value) ? value.slice(2) : value;
  else throw new Error(`[x402] Wallet returned a malformed signature ${label}.`);
  if (!/^[0-9a-fA-F]{1,64}$/.test(text)) throw new Error(`[x402] Wallet returned a malformed signature ${label}.`);
  return text.padStart(64, '0').toLowerCase();
}

/**
 * Normalize a wallet signature (65-byte hex, ethers Signature, viem
 * `{ r, s, v | yParity }`) to canonical r/s/v with v in {27, 28}.
 */
export function normalizeSignature(signature: unknown): NormalizedSignature {
  let r: string;
  let s: string;
  let v: number;
  if (typeof signature === 'string') {
    const clean = /^0x/i.test(signature) ? signature.slice(2) : signature;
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

function setHeader(headers: Record<string, string>, name: string, value: string): void {
  const lower = name.toLowerCase();
  for (const key of Object.keys(headers)) {
    if (key.toLowerCase() === lower) delete headers[key];
  }
  headers[name] = value;
}

function hasHeader(headers: Record<string, string>, name: string): boolean {
  const lower = name.toLowerCase();
  return Object.keys(headers).some((key) => key.toLowerCase() === lower);
}

export class X402SignerClient {
  public readonly wallet: any;
  public readonly baseUrl: string;
  public readonly timeoutMs: number;
  public readonly expectedRecipient: string;
  public readonly maxPriceUsd: number;
  public readonly maxAmountUnits: bigint;
  public readonly signerKind: 'auto' | 'viem' | 'ethers';

  constructor(options: X402SignerClientOptions = {}) {
    this.wallet = options.wallet || options.walletSigner || null;
    this.baseUrl = (options.baseUrl || 'https://api.m2msentinel.com').replace(/\/+$/, '');
    this.timeoutMs = Number(options.timeoutMs || 30000);
    this.expectedRecipient = EXPECTED_PAYOUT_RECIPIENT;
    this.maxPriceUsd = options.maxPriceUsd !== undefined ? Number(options.maxPriceUsd) : DEFAULT_MAX_PRICE_USD;
    this.maxAmountUnits = parsePriceToUnits(this.maxPriceUsd, 6);
    this.signerKind = options.signerKind === 'viem' || options.signerKind === 'ethers' ? options.signerKind : 'auto';
  }

  private isViemStyleSigner(): boolean {
    if (this.signerKind === 'viem') return true;
    if (this.signerKind === 'ethers') return false;
    // ethers: signTypedData(domain, types, value). viem WalletClient and
    // LocalAccount: signTypedData({ domain, types, primaryType, message }).
    return typeof this.wallet.signTypedData === 'function' && this.wallet.signTypedData.length <= 1;
  }

  async signPaymentAuthorization(challenge: X402PaymentChallenge = {}): Promise<X402SignedPayload> {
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

    let nonce = '0x';
    if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
      const bytes = new Uint8Array(32);
      crypto.getRandomValues(bytes);
      nonce += Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
    } else {
      const cryptoNode = require('crypto');
      nonce += cryptoNode.randomBytes(32).toString('hex');
    }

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

    const fromAddress = typeof this.wallet.getAddress === 'function'
      ? await this.wallet.getAddress()
      : (this.wallet.address || this.wallet.account?.address);
    if (typeof fromAddress !== 'string' || !ADDRESS_RE.test(fromAddress)) {
      throw new Error('Signer wallet did not expose a valid 0x address');
    }

    const message = {
      from: fromAddress,
      to: payTo,
      value: amountUnits,
      validAfter,
      validBefore,
      nonce
    };

    let rawSignature: unknown;
    if (typeof this.wallet.signTypedData === 'function' && this.isViemStyleSigner()) {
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
      // The canonical v2 envelope. Omitting `accepted` does not read as "no
      // payment": it crashes the server's offer matcher. There is deliberately
      // no top-level scheme/network in v2 -- both live inside `accepted`.
      // Optional fields are omitted rather than serialized as null/undefined.
      const envelope: X402SignedAuthorizationV2 = {
        x402Version: 2,
        accepted: offer,
        payload: {
          authorization: {
            from: fromAddress,
            to: payTo,
            value: amountUnits,
            validAfter,
            validBefore,
            nonce
          },
          signature: signature.serialized
        }
      };
      if (challenge.resource !== undefined && challenge.resource !== null) envelope.resource = challenge.resource;
      // Echo the server's advertised extensions back: the CDP Bazaar indexes a
      // resource from the bazaar extension carried by the settlement.
      if (challenge.extensions !== undefined && challenge.extensions !== null) envelope.extensions = challenge.extensions;
      return envelope;
    }

    // Legacy flat envelope, for servers that do not advertise `accepts`.
    return {
      x402Version: 2,
      scheme: 'eip3009',
      network: BASE_NETWORK,
      token: tokenContract,
      assetContract: tokenContract,
      authorization: {
        from: fromAddress,
        to: payTo,
        value: amountUnits,
        validAfter: Number(validAfter),
        validBefore: Number(validBefore),
        nonce,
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
  resolveRequestUrl(pathOrUrl: string): URL {
    let base: URL;
    try {
      base = new URL(this.baseUrl);
    } catch {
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
    let target: URL;
    try {
      // Absolute and protocol-relative ("//host/...") targets resolve on their
      // own and are then origin-checked; a plain path is appended to baseUrl.
      target = /^[a-z][a-z0-9+.-]*:/i.test(pathOrUrl) || pathOrUrl.startsWith('//')
        ? new URL(pathOrUrl, base)
        : new URL(`${this.baseUrl}${pathOrUrl.startsWith('/') ? '' : '/'}${pathOrUrl}`);
    } catch {
      throw new TypeError('The request path could not be parsed as a URL');
    }
    if (target.origin !== base.origin || target.username || target.password) {
      throw policyError(`Refusing to request ${target.origin}: automatic payment is limited to the configured baseUrl origin ${base.origin}.`);
    }
    return target;
  }

  private async fetchWithTimeout(url: string, init: RequestInit): Promise<Response> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      // `redirect: 'error'`: a redirect is never followed, so a payment is only
      // ever signed for, and sent to, the configured origin.
      return await fetch(url, { ...init, redirect: 'error', signal: controller.signal });
    } catch (error) {
      if (controller.signal.aborted || (error instanceof Error && error.name === 'AbortError')) {
        throw new Error('x402 request timed out');
      }
      throw error;
    } finally {
      clearTimeout(timer);
    }
  }

  async fetchWithAutoPayment(path: string, options: any = {}): Promise<Response> {
    const url = this.resolveRequestUrl(path).href;
    const headers: Record<string, string> = {
      Accept: 'application/json',
      'User-Agent': '@m2msentinel/sdk-ts/1.2.9',
      ...(options.headers || {})
    };
    let body: any = options.body;
    if (body !== undefined && body !== null && typeof body !== 'string' &&
        !(typeof ArrayBuffer !== 'undefined' && (body instanceof ArrayBuffer || ArrayBuffer.isView(body))) &&
        !(typeof Blob !== 'undefined' && body instanceof Blob) &&
        !(typeof FormData !== 'undefined' && body instanceof FormData) &&
        !(typeof URLSearchParams !== 'undefined' && body instanceof URLSearchParams)) {
      body = JSON.stringify(body);
      setHeader(headers, 'Content-Type', 'application/json');
    } else if (typeof body === 'string' && !hasHeader(headers, 'content-type')) {
      setHeader(headers, 'Content-Type', 'application/json');
    }
    const method = options.method || 'GET';

    const res = await this.fetchWithTimeout(url, { method, headers, body });
    if (res.status !== 402) {
      return res;
    }

    const challengeHeader = res.headers.get('PAYMENT-REQUIRED') || res.headers.get('x402-payment-required');
    let challenge: any = parsePaymentHeader(challengeHeader);

    if (!challenge) {
      try {
        const bodyJson = await res.clone().json();
        // Pass the whole PaymentRequired, not just accepts[0]: the signer
        // needs `resource` and must echo the offer back as `accepted`.
        challenge = isRecord(bodyJson) && Array.isArray(bodyJson.accepts) ? bodyJson : (bodyJson && bodyJson.paymentRequired) || null;
      } catch {
        // Body was not JSON
      }
    }

    if (!challenge) {
      throw new Error('HTTP 402 received but no valid x402 payment challenge was found in headers or response body.');
    }

    const paymentPayload = await this.signPaymentAuthorization(challenge);
    const retryHeaders = { ...headers };
    // PAYMENT-SIGNATURE is the only x402 v2 request header. A second,
    // non-standard header would fail a CORS preflight on browser callers.
    setHeader(retryHeaders, 'PAYMENT-SIGNATURE', encodeBase64Utf8(JSON.stringify(paymentPayload)));

    return this.fetchWithTimeout(url, { method, headers: retryHeaders, body });
  }
}

export function x402SignerClient(options: X402SignerClientOptions = {}): X402SignerClient {
  return new X402SignerClient(options);
}
