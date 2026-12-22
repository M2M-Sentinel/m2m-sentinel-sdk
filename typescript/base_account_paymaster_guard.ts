import type { M2MSentinelClient, TransactionPreflightRequest } from './index';

export interface WalletSendCallsCall {
  to: string;
  data: string;
  /** Base Account uses canonical 0x quantities for call value. */
  value?: string;
  capabilities?: Record<string, Record<string, unknown>>;
  flowControl?: Record<string, unknown>;
}

export interface WalletSendCallsParams {
  version: '1.0';
  id?: string;
  from: string;
  /** Deliberately restricted to Base's canonical wallet_sendCalls value. */
  chainId: '0x2105';
  atomicRequired?: boolean;
  calls: WalletSendCallsCall[];
  capabilities?: Record<string, Record<string, unknown>>;
}

export interface WalletSendCallsRequest {
  method: 'wallet_sendCalls';
  params: [WalletSendCallsParams];
}

export interface Eip1193Provider {
  request(request: WalletSendCallsRequest): Promise<unknown>;
}

export type BaseTrustLevel = 'HIGH_TRUST_PRIMARY' | 'QUORUM_PUBLIC';

export interface BaseObservationBlock {
  status: 'PINNED';
  chainId: number | string;
  network: 'eip155:8453';
  blockNumber: number | string;
  blockHash: string;
  blockTag: string;
  trustLevel: BaseTrustLevel;
  [key: string]: unknown;
}

export interface BaseSimulationObservation {
  attempted: true;
  trusted: true;
  outcome: 'NOT_ATTEMPTED' | 'SUCCEEDED' | 'REVERTED' | 'UNAVAILABLE' | 'MALFORMED';
  blockTag: string;
  evidenceOnly: true;
  note?: string;
  [key: string]: unknown;
}

export interface BaseRpcObservation {
  pinnedBlockTag: string;
  stateBearingCallCount: number;
  failedReadCount: 0;
  failures: unknown[];
  calls: BaseRpcObservationCall[];
  [key: string]: unknown;
}

export interface BaseRpcObservationCall {
  method?: string;
  params?: unknown[];
  blockTag?: string | null;
  status?: 'OK' | 'UNSUPPORTED_OPTIONAL_METHOD' | 'EXECUTION_ERROR' | string;
  trustLevel?: BaseTrustLevel | 'DEGRADED_LOW_TRUST';
  [key: string]: unknown;
}

export interface BaseCapabilityEvidence {
  sourceAddress: string;
  executionRole: 'RESOLVED_EXECUTING_CODE' | 'SELECTED_DIAMOND_FACET';
  transactionSelector: string | null;
  dissection: BaseDissection;
  dependencies?: Array<{ address: string; dissection: BaseDissection }>;
  notASafetyGuarantee: true;
  reachability: 'NOT_ESTABLISHED';
  [key: string]: unknown;
}

export interface BaseDissectionCapability {
  type: string;
  [key: string]: unknown;
}

export interface BaseDissection {
  isValidContract: true;
  bytecodeSizeBytes: number;
  targetBytecodeHash: string;
  capabilities: BaseDissectionCapability[];
  detectedCapabilities: string[];
  [key: string]: unknown;
}

export interface BaseBytecodeHashes {
  runtimeBytecodeHash: string | null;
  finalTargetBytecodeHash: string;
  facetBytecodeHash: string | null;
  facetBytecodeHashes: unknown[];
  [key: string]: unknown;
}

export interface BaseAccountPreflightObservation {
  status: 'SUCCESS';
  operation: 'TRANSACTION_PREFLIGHT_OBSERVATION';
  request: TransactionPreflightRequest;
  selectorHex: string | null;
  surfaceTarget: string;
  resolvedExecutionTarget: string;
  resolution: Record<string, unknown> & {
    status: 'COMPLETE';
    resolutionComplete: true;
    delegateDependencies?: Array<{
      from: string;
      to: string;
      kind: 'CONSTANT_LINKED_LIBRARY';
      callSites: number[];
      bytecodeSizeBytes: number;
      runtimeBytecodeHash: string;
      blockTag: string;
    }>;
  };
  evidenceGrade: true;
  evidenceStatus: 'VERIFIED';
  effectiveTrust: BaseTrustLevel;
  observationBlock: BaseObservationBlock;
  simulationObservation: BaseSimulationObservation;
  rpcObservation: BaseRpcObservation;
  capabilityEvidence: BaseCapabilityEvidence;
  bytecodeHashes: BaseBytecodeHashes;
  notASafetyGuarantee: true;
  reachability: 'NOT_ESTABLISHED';
  limitations: string[];
  conclusion: null;
  [key: string]: unknown;
}

export interface BaseAccountGuardContext {
  callIndex: number;
  index: number;
  call: WalletSendCallsCall;
  transaction: TransactionPreflightRequest;
  request: WalletSendCallsRequest;
  params: WalletSendCallsParams;
  [key: string]: unknown;
}

export type BaseAccountCallerPolicyResult =
  | true
  | false
  | null
  | undefined
  | { allow: true; reason?: string }
  | { allow: false; reason?: string };

export type BaseAccountCallerPolicy = (
  observation: BaseAccountPreflightObservation,
  context: BaseAccountGuardContext
) => BaseAccountCallerPolicyResult | Promise<BaseAccountCallerPolicyResult>;

export interface GuardWalletSendCallsOptions {
  client: Pick<M2MSentinelClient, 'preflightTransaction'>;
  provider: Eip1193Provider;
  request: WalletSendCallsRequest;
  policy: BaseAccountCallerPolicy;
  context?: Record<string, unknown>;
}

export interface BaseAccountPaymasterGuardOptions {
  client: Pick<M2MSentinelClient, 'preflightTransaction'>;
  policy: BaseAccountCallerPolicy;
}

export interface BaseAccountGuardCallOptions {
  policy?: BaseAccountCallerPolicy;
  context?: Record<string, unknown>;
}

export interface BaseAccountObservationIdentity {
  blockNumber: bigint;
  blockTag: string;
  blockHash: string;
  effectiveTrust: BaseTrustLevel;
  blockTrustLevel: BaseTrustLevel;
  finalTargetBytecodeHash: string;
}

interface WalletSendCallsInputErrorInstance extends TypeError {
  readonly code: 'INVALID_WALLET_SEND_CALLS_INPUT';
  readonly field: string;
}

interface ExecutionIdentityBlockedErrorInstance extends Error {
  readonly code: string;
}

interface BaseAccountPaymasterGuardInstance {
  request(provider: Eip1193Provider, request: WalletSendCallsRequest, options?: BaseAccountGuardCallOptions): Promise<unknown>;
  sendCalls(provider: Eip1193Provider, request: WalletSendCallsRequest, options?: BaseAccountGuardCallOptions): Promise<unknown>;
  preflightTransaction(transaction: TransactionPreflightRequest, options?: { policy?: BaseAccountCallerPolicy; signAndSend: (tx: any, obs: any) => Promise<unknown>; context?: Record<string, unknown> }): Promise<unknown>;
  guardTransaction(transaction: TransactionPreflightRequest, options?: { policy?: BaseAccountCallerPolicy; signAndSend: (tx: any, obs: any) => Promise<unknown>; context?: Record<string, unknown> }): Promise<unknown>;
}

export interface PreflightBeforeSigningOptions {
  client: Pick<M2MSentinelClient, 'preflightTransaction'>;
  transaction: TransactionPreflightRequest;
  policy: (
    observation: BaseAccountPreflightObservation,
    context: { transaction: TransactionPreflightRequest; [key: string]: unknown }
  ) => BaseAccountCallerPolicyResult | Promise<BaseAccountCallerPolicyResult>;
  signAndSend: (transaction: TransactionPreflightRequest, observation: BaseAccountPreflightObservation) => Promise<unknown>;
  context?: Record<string, unknown>;
}

// This source-distributed TypeScript entrypoint targets Node.js/CommonJS
// (Node >=18). It intentionally loads the public runtime adapter through
// Node's require and is not a browser-targeted bundle.
//
// The adapter is resolved from every supported layout, so importing this
// module works on its own: `typescript/*.ts` beside the SDK root (source or
// ts-node), `typescript/dist/*.js` compiled in place, a clean-room copy whose
// parent holds the adapter, and an installed `@m2msentinel/sdk` package. A
// candidate is accepted only if it exposes the adapter API, so this module can
// never resolve to itself.
const RUNTIME_CANDIDATES = [
  '../base_account_paymaster_guard.js',
  '../../base_account_paymaster_guard.js',
  '@m2msentinel/sdk/base_account_paymaster_guard.js'
];
let cachedRuntime: any = null;

function runtime(): any {
  if (cachedRuntime) return cachedRuntime;
  const failures: string[] = [];
  for (const candidate of RUNTIME_CANDIDATES) {
    try {
      const loaded = require(candidate);
      if (loaded && typeof loaded.guardWalletSendCalls === 'function' &&
          typeof loaded.validateWalletSendCallsRequest === 'function' &&
          typeof loaded.BaseAccountPaymasterGuard === 'function') {
        cachedRuntime = loaded;
        return loaded;
      }
      failures.push(`${candidate}: not the M2M Sentinel guard adapter`);
    } catch (error) {
      const code = error && typeof error === 'object' ? (error as { code?: unknown }).code : undefined;
      if (code !== 'MODULE_NOT_FOUND') throw error;
      failures.push(`${candidate}: not found`);
    }
  }
  throw new Error(
    'The M2M Sentinel base_account_paymaster_guard.js runtime adapter could not be resolved. ' +
    'Install @m2msentinel/sdk or keep typescript/ beside the SDK root. Tried: ' + failures.join('; ')
  );
}

export const BASE_CHAIN_ID: 8453 = runtime().BASE_CHAIN_ID;
export const BASE_CHAIN_HEX: '0x2105' = runtime().BASE_CHAIN_HEX;
export const BASE_NETWORK: 'eip155:8453' = runtime().BASE_NETWORK;
export const MAX_CALLS: number = runtime().MAX_CALLS;
export const MAX_PREFLIGHT_CONCURRENCY: number = runtime().MAX_PREFLIGHT_CONCURRENCY;
export const MAX_RPC_OBSERVATION_CALLS: number = runtime().MAX_RPC_OBSERVATION_CALLS;
export const MAX_DATA_BYTES: number = runtime().MAX_DATA_BYTES;

export const WalletSendCallsInputError: {
  new (field: string, message: string): WalletSendCallsInputErrorInstance;
} = runtime().WalletSendCallsInputError;
export const ExecutionIdentityBlockedError: {
  new (code: string, message: string): ExecutionIdentityBlockedErrorInstance;
} = runtime().ExecutionIdentityBlockedError;
export const PreflightInputError = WalletSendCallsInputError;
export const PreflightBlockedError = ExecutionIdentityBlockedError;

export function isAffirmativePolicyResult(value: unknown): value is true | { allow: true; reason?: string } {
  return runtime().isAffirmativePolicyResult(value);
}

export function validateWalletSendCallsRequest(request: unknown): WalletSendCallsRequest {
  return runtime().validateWalletSendCallsRequest(request);
}

export const normalizeWalletSendCallsRequest = validateWalletSendCallsRequest;

export function transactionFromCall(params: WalletSendCallsParams, call: WalletSendCallsCall, index = 0): TransactionPreflightRequest {
  return runtime().transactionFromCall(params, call, index);
}

export const toPreflightTransaction = transactionFromCall;

export function assertObservationReady(
  observation: unknown,
  transaction: TransactionPreflightRequest
): BaseAccountObservationIdentity {
  return runtime().assertObservationReady(observation, transaction);
}

export function guardWalletSendCalls(options: GuardWalletSendCallsOptions): Promise<unknown> {
  return runtime().guardWalletSendCalls(options);
}

export const preflightWalletSendCalls = guardWalletSendCalls;
export const sendCallsWithPreflight = guardWalletSendCalls;
export const executeWalletSendCalls = guardWalletSendCalls;

export function preflightBeforeSigning(options: PreflightBeforeSigningOptions): Promise<unknown> {
  return runtime().preflightBeforeSigning(options);
}

export const guardTransaction = preflightBeforeSigning;
export const preflightTransactionBeforeSigning = preflightBeforeSigning;

export const BaseAccountPaymasterGuard: {
  new (options: BaseAccountPaymasterGuardOptions): BaseAccountPaymasterGuardInstance;
} = runtime().BaseAccountPaymasterGuard;
export const BaseAccountExecutionGuard = BaseAccountPaymasterGuard;

export function createBaseAccountPaymasterGuard(options: BaseAccountPaymasterGuardOptions): BaseAccountPaymasterGuardInstance {
  return new BaseAccountPaymasterGuard(options);
}

export const createExecutionIdentityGuard = createBaseAccountPaymasterGuard;

export function createPublicClient(options: {
  apiKey: string;
  baseUrl?: string;
  timeoutMs?: number;
  sdk?: { M2MSentinelClient: typeof M2MSentinelClient };
}): M2MSentinelClient {
  // Default to this TypeScript SDK's own client instead of letting the
  // JavaScript adapter fall back to its sibling index.js. The require is lazy
  // because index.ts re-exports this module.
  const sdk = options && options.sdk
    ? options.sdk
    : { M2MSentinelClient: require('./index').M2MSentinelClient as typeof M2MSentinelClient };
  return runtime().createPublicClient({ ...options, sdk });
}
