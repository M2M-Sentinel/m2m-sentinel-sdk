# SDK changelog

## 1.2.9 — release candidate (not a publication claim)

### npm (both aliases, since 1.2.8)

- AgentKit audit observations preserve explicit `true` and `false`. Missing or
  non-boolean proxy evidence now gives `isProxy: null`, `proxyStatusKnown: false`
  and `UNKNOWN` in the summary. Test `isProxy === false`, not falsiness.
- Align the AgentKit and JavaScript/TypeScript signer User-Agents and bundled
  TypeScript package metadata with the SDK version.
- Type optional `resolution.delegateDependencies`, `capabilityEvidence.dependencies`
  and `simulationObservation.note` on TypeScript guard observations. This does
  not change guard policy or make untrusted simulations eligible.

### Python (since 1.2.7; no 1.2.8 release)

- Restrict automatic x402 payment to the configured origin and refuse redirects.
  Validate the offer scheme, Base network, USDC asset, recipient, token metadata,
  amount and authorization window before signing.
- Validate and encode address and symbol path segments. Use client defaults for
  omitted base URLs and timeouts, including framework calls passing `None`.
- LangChain returns JSON rather than Python object text. CrewAI formats the
  nested audit response with capability, proxy and provenance observations.
