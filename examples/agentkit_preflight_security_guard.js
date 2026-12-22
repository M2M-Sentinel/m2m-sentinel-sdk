'use strict';

/**
 * 🛡️ M2M Sentinel + Coinbase AgentKit — Pre-Signing Preflight Guard
 *
 * Demonstrates how an autonomous agent inspects target contract bytecode,
 * resolves EIP-1967/UUPS proxy implementations, and applies a caller-defined
 * execution policy before submitting transactions to the Base blockchain.
 */

const fs = require('node:fs');
const path = require('node:path');
const sourceEntry = path.join(__dirname, '..', 'public', 'sdk', 'index.js');
const { m2mSentinelActionProvider } = fs.existsSync(sourceEntry) ? require(sourceEntry) : require('../index.js');

// Public contract address used for demonstration:
const VERIFIED_BASE_USDC = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';

function establishedProxyStatus(audit) {
  // Require raw proxyResolution evidence including resolutionComplete and target bounds.
  const proxy = audit?.proxyResolution;
  if (typeof proxy?.isProxy !== 'boolean' || proxy.resolutionComplete !== true) return false;
  if (!proxy.isProxy) return proxy.proxyType === undefined || proxy.proxyType === 'NONE';
  if (proxy.proxyType !== undefined && ![
    'EIP1967_DIRECT', 'EIP1822_UUPS', 'ZEPPELINOS_LEGACY', 'EIP1967_BEACON',
    'EIP1167_MINIMAL_PROXY', 'EIP7702_DELEGATED_EOA'
  ].includes(proxy.proxyType)) return false;
  const target = proxy.targetAddress;
  return proxy.targetCodeEmpty !== true && typeof target === 'string' &&
    /^0x(?!0{40}$)[0-9a-f]{40}$/i.test(target) &&
    target.toLowerCase() !== VERIFIED_BASE_USDC.toLowerCase() &&
    target.toLowerCase() !== String(audit.address).toLowerCase();
}

async function main() {
  console.log('================================================================');
  console.log('🤖 COINBASE AGENTKIT — AUTONOMOUS PREFLIGHT SECURITY GUARD');
  console.log('================================================================\n');

  // 1. Instantiate the M2M Sentinel Action Provider
  const sentinel = m2mSentinelActionProvider({
    baseUrl: 'https://api.m2msentinel.com'
  });

  console.log('✅ Action Provider initialized:', sentinel.name);
  console.log('✅ Supported Networks: Base Mainnet (8453)\n');

  // 2. Scenario A: Inspecting a canonical Base contract (Base USDC)
  console.log(`[Scenario A] Inspecting canonical contract: ${VERIFIED_BASE_USDC}...`);
  const auditAction = sentinel.getActions().find(a => a.name === 'm2m_audit_contract');

  if (!auditAction) {
    throw new Error('Audit action not found in Action Provider');
  }

  const resultStr = await auditAction.invoke({ address: VERIFIED_BASE_USDC });
  const result = JSON.parse(resultStr);
  if (result.status !== 'SUCCESS') {
    console.log(`Policy Check: BLOCKED (HTTP ${result.statusCode ?? 'unknown'}: ${result.error || 'AUDIT_FAILED'})`);
    return;
  }
  const { observation } = result;
  if (result.notASafetyGuarantee !== true || !observation) {
    console.log('Policy Check: BLOCKED (MISSING_CAPABILITY_OBSERVATION_SEMANTICS)');
    return;
  }
  const audit = result.data?.audit;
  if (!establishedProxyStatus(audit)) {
    console.log('Policy Check: BLOCKED (proxy status not established)');
    return;
  }
  const { isProxy, targetAddress } = audit.proxyResolution;

  console.log('⚡ Preflight Audit Result:');
  console.log(`   • Is Proxy:           ${isProxy}`);
  console.log(`   • Implementation:     ${isProxy ? targetAddress : 'N/A'}`);
  console.log(`   • Trust Level:        ${observation.trustLevel || 'NOT_REPORTED'}`);
  console.log('   ℹ️  Observation complete; the caller still owns the execution policy.\n');

  // 3. Scenario B: Preflight Gating Logic for Autonomous Agents
  console.log('[Scenario B] Example Caller-Defined Execution Policy:');

  function callerPolicy(audit) {
    if (audit.isContract !== true) {
      return { allow: false, reason: 'CONTRACT_NOT_ESTABLISHED' };
    }
    // This example caller specifically requires independent public-node agreement.
    if (audit.trustLevel !== 'QUORUM_PUBLIC') {
      return { allow: false, reason: 'PUBLIC_QUORUM_REQUIRED' };
    }
    return { allow: true, reason: 'CALLER_POLICY_PASSED_FOR_THIS_EXAMPLE' };
  }

  const evaluation = callerPolicy(observation);
  console.log(`   • Policy Check: ${evaluation.allow ? 'PASSED' : 'BLOCKED'} (${evaluation.reason})`);
  console.log('   ℹ️  This policy result is not a safety, exploitability, or maliciousness claim.');
  console.log('================================================================');
}

if (require.main === module) {
  main().catch(err => {
    console.error('Execution error:', err);
    process.exitCode = 1;
  });
}

module.exports = { main };
