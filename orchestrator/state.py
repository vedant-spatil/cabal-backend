from typing import TypedDict, List, Dict, Any, Optional
from langgraph.graph import add_messages

class SwarmState(TypedDict):
    target_url: str
    scan_id: str
    phase: str # recon | vuln | auth | report
    findings: List[Dict]
    graph_nodes: List[Dict]
    messages: List[Any]
    error: Optional[str]
