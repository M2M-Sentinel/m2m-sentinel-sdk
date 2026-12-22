---
name: m2m-sentinel
description: Deterministic EVM bytecode capability observations, EIP-1967 proxy resolution, current gas-price telemetry, and sourced market observations for autonomous applications on Base (Chain ID 8453).
---

# M2M Sentinel Agent Skill

Use this skill whenever an autonomous agent or application needs to inspect smart contracts on Base before executing transactions, approvals, or swaps.

## 1. Quick Capabilities Overview

- **`m2m_audit_contract(address)`**: Disassembles EVM bytecode to identify capability opcodes (`DELEGATECALL`, `SELFDESTRUCT`, dynamic jumps) and resolves EIP-1967 transparent/beacon proxies.
- **`m2m_get_gas_metrics()`**: Current Base gas price and RPC provenance telemetry.
- **`m2m_get_token_price(symbol)`**: Sourced Base DEX price observation for allowlisted assets (e.g. USDC, WETH).
- **`m2m_get_dex_liquidity()`**: Aggregate tracked Base DEX pool reserve depth and volume telemetry; it does not filter by trading pair.
- **`m2m_get_whale_signals()`**: Tracked recent high-value ERC-20 transfer signals on Base (up to 50 events).
- **`m2m_get_service_status()`**: Operational availability and health status of M2M Sentinel upstream Base RPC quorum and persistence rails.

The stdio MCP wrapper reads `M2M_SENTINEL_API_KEY` when set. Protected upstream calls may return structured HTTP 401, 402, 429, or 503 responses; x402 payment metadata is surfaced, but the wrapper does not sign payments.

Install commands in this skill are pinned to the last-verified npm (`1.2.8`) and Python (`1.2.7`) releases. A different version in local source package metadata is a candidate and does not establish registry publication or installability.

---

## 2. Integration Pathways

### A. Model Context Protocol (MCP) — Instant Stdio
Add to your agent or IDE config (`claude_desktop_config.json`, Cursor, Windsurf):

```json
{
  "mcpServers": {
    "m2m-sentinel": {
      "command": "npx",
      "args": ["-y", "m2m-sentinel-sdk@1.2.8"]
    }
  }
}
```

### B. Node.js / TypeScript SDK
```bash
npm install m2m-sentinel-sdk@1.2.8
```

```typescript
import { M2MSentinelClient } from 'm2m-sentinel-sdk';

const sentinel = new M2MSentinelClient();
const analysis = await sentinel.auditContract('0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913');

console.log(analysis.audit.verdict.executableCapabilities);
console.log(analysis.audit.dissection.capabilities);
console.log(analysis.audit.proxyResolution.targetAddress);

// M2M Sentinel supplies observations, not a transaction decision. Pass these
// fields to an explicit policy owned by the embedding application.
```

### C. Python SDK
```bash
pip install m2m-sentinel==1.2.7
```

```python
from m2m_sentinel import M2MSentinelClient

client = M2MSentinelClient()
audit = client.audit_contract("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913")
print(f"Proxy detected: {audit['audit']['proxyResolution']['isProxy']}")
```

### D. Coinbase AgentKit
```javascript
const { m2mSentinelActionProvider } = require('m2m-sentinel-sdk/agent_adapter');
// Pass to AgentKit.from({ actionProviders: [m2mSentinelActionProvider()] })
```

### E. ElizaOS (ai16z)
```javascript
const { m2mSentinelPlugin } = require('m2m-sentinel-sdk/eliza_plugin');
// Add to runtime plugins list
```

### F. LangChain & LangGraph
```javascript
const { M2MSentinelLangChainTools } = require('m2m-sentinel-sdk/langchain_tool');
const tools = new M2MSentinelLangChainTools().getTools();
```

---

## 3. Machine-Readable Discovery & Micropayments
- **x402 Bazaar Endpoint**: `https://m2msentinel.com/.well-known/x402`
- **Hosted Streamable HTTP MCP Gateway**: `https://api.m2msentinel.com/mcp`
- **Settlement**: USDC on Base (`0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`) to operator `0x6d6c398390cfb88f1cd42715b84906a0bd6652aa`.
