"""
CrewAI BaseTool Integration for M2M Sentinel.
Compatible with CrewAI Python Agents.
"""

from typing import Any, Dict, Type, Optional
from .client import DEFAULT_BASE_URL, M2MSentinelClient

try:
    from pydantic import BaseModel, Field
except ImportError:
    class BaseModel:
        pass
    def Field(*args, **kwargs):
        return None

try:
    from crewai.tools import BaseTool
except ImportError:
    try:
        from langchain_core.tools import BaseTool
    except ImportError:
        class BaseTool:
            name: str = ""
            description: str = ""
            args_schema: Optional[Type[BaseModel]] = None

            def _run(self, *args, **kwargs):
                raise NotImplementedError()


class ContractAuditSchema(BaseModel):
    address: str = Field(..., description="Target EVM contract address on Base (0x-prefixed 40-hex).")


class M2MSentinelCrewAITool(BaseTool):
    name: str = "Base Contract Capability Auditor"
    description: str = (
        "Inspects EVM bytecode of any Base smart contract to identify opcode capabilities "
        "(DELEGATECALL, SELFDESTRUCT, dynamic jumps) and resolve EIP-1967 proxy implementations. "
        "Use this tool before approving token spends or executing automated swaps."
    )
    args_schema: Type[BaseModel] = ContractAuditSchema
    client: Optional[M2MSentinelClient] = None

    def __init__(self, api_key: Optional[str] = None, base_url: Optional[str] = None, **kwargs):
        super().__init__(**kwargs)
        # base_url=None means "use the default", never an attribute error.
        self.client = M2MSentinelClient(api_key=api_key, base_url=base_url or DEFAULT_BASE_URL)

    def _run(self, address: str) -> str:
        try:
            response = self.client.audit_contract(address)
            return summarize_audit(response, address)
        except Exception as e:
            return f"Failed to audit contract {address}: {str(e)}"


def _mapping(value) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _capability_names(audit: Dict[str, Any]):
    """Executable capability names, from the verdict or the dissection evidence."""
    verdict = _mapping(audit.get("verdict"))
    names = verdict.get("executableCapabilities")
    if not isinstance(names, list):
        items = _mapping(audit.get("dissection")).get("capabilities")
        names = []
        for item in items if isinstance(items, list) else []:
            name = item if isinstance(item, str) else _mapping(item).get("type")
            if isinstance(name, str) and name:
                names.append(name)
    return [str(name) for name in names if name]


def summarize_audit(response, address: str) -> str:
    """Render the real /v1/audit response fields; never invent a value."""
    audit = _mapping(_mapping(response).get("audit"))
    proxy = _mapping(audit.get("proxyResolution"))
    provenance = _mapping(audit.get("provenance"))
    capabilities = _capability_names(audit)
    return (
        f"M2M Sentinel Analysis for {audit.get('address') or address}:\n"
        f"- Capability Rating: {audit.get('capabilityRating') or 'NOT_REPORTED'}\n"
        f"- Is Proxy: {bool(proxy.get('isProxy', False))}\n"
        f"- Proxy Type: {proxy.get('proxyType') or 'NONE'}\n"
        f"- Target Implementation: {proxy.get('targetAddress') or 'N/A'}\n"
        f"- Static Capabilities: {', '.join(capabilities) or 'NONE_OBSERVED'}\n"
        f"- Evidence Source: {provenance.get('source') or 'NOT_REPORTED'}\n"
        f"- Trust Level: {provenance.get('trustLevel') or 'NOT_REPORTED'}\n"
        f"- Reachability: {audit.get('reachability') or 'NOT_ESTABLISHED'}\n"
        "- Static capability observation only; not a safety guarantee."
    )
