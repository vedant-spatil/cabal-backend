from typing import TypedDict, List, Dict, Any, Optional

class SwarmState(TypedDict):
    target_url: str
    scan_id: str
    phase: str                  # recon | vuln | auth | report | persist
    findings: List[Dict]        # accumulated evidence-backed findings
    endpoints: List[Dict]       # structured endpoints discovered by recon {url, method, params, source}
    mcp_available: bool         # True if at least one MCP server connected during recon
    messages: List[Any]         # LLM message history
    error: Optional[str]
