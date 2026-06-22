import logging
import uuid

from langchain_mcp_adapters.client import MultiServerMCPClient
from orchestrator.state import SwarmState
from core.config import settings

logger = logging.getLogger(__name__)
COMMON_PARAMS = ["q", "id", "search", "query", "page", "user", "name", "input"]


def _endpoints_to_test(state: SwarmState) -> list[dict]:
    eps = [e for e in state.get("endpoints", []) if e.get("params")]
    if eps:
        return eps
    target = state["target_url"].rstrip("/")
    return [{"url": f"{target}/", "params": COMMON_PARAMS, "method": "GET", "source": "fallback"}]


async def _call_tool(client: MultiServerMCPClient, name: str, args: dict) -> dict | None:
    try:
        tools = {t.name: t for t in await client.get_tools()}
        if name not in tools:
            return None
        return await tools[name].ainvoke(args)
    except Exception as e:
        logger.warning("vuln_node: tool '%s' failed: %s", name, e)
        return None


def _as_dict(result):
    if isinstance(result, dict):
        return result
    if isinstance(result, list):
        if result and isinstance(result[0], dict):
            return result[0]
        return {"items": result}
    return {}


async def vuln_node(state: SwarmState) -> SwarmState:
    target_url = state["target_url"]
    approved_host = state.get("approved_host", "")
    mcp_config = {
        "sqli": {"url": settings.MCP_SQLI_URL, "transport": "sse"},
        "nuclei": {"url": settings.MCP_NUCLEI_URL, "transport": "sse"},
    }
    findings = []
    try:
        client = MultiServerMCPClient(mcp_config)
        for ep in _endpoints_to_test(state):
            ep_url = ep.get("url", target_url)
            params = ep.get("params", [])
            for param in params:
                sqli_result = _as_dict(await _call_tool(client, "check_sqli", {"url": ep_url, "parameter": param}))
                if sqli_result and sqli_result.get("vulnerable"):
                    for hit in sqli_result.get("findings", []):
                        findings.append({
                            "id": str(uuid.uuid4()), "phase": "vuln", "type": "sqli",
                            "endpoint": ep_url, "parameter": param,
                            "detail": f"SQL injection confirmed on {ep_url} parameter '{param}'",
                            "severity": "critical",
                            "evidence": {"payload": hit.get("payload"), "target": hit.get("target"), "evidence": hit.get("evidence")},
                            "source": "sqli_mcp",
                        })

                xss_result = _as_dict(await _call_tool(client, "check_xss", {"url": ep_url, "parameter": param}))
                if xss_result and xss_result.get("vulnerable"):
                    for hit in xss_result.get("findings", []):
                        findings.append({
                            "id": str(uuid.uuid4()), "phase": "vuln", "type": "xss",
                            "endpoint": ep_url, "parameter": param,
                            "detail": f"Reflected XSS confirmed on {ep_url} parameter '{param}'",
                            "severity": "high",
                            "evidence": {"payload": hit.get("payload"), "target": hit.get("target"), "evidence": hit.get("evidence")},
                            "source": "xss_mcp",
                        })

        nuclei_result = _as_dict(await _call_tool(client, "run_nuclei", {"url": target_url, "approved_host": approved_host}))
        if nuclei_result:
            for hit in nuclei_result.get("findings", []):
                severity = (hit.get("info", {}).get("severity") or "medium").lower()
                name = hit.get("info", {}).get("name") or hit.get("template-id", "nuclei-finding")
                findings.append({
                    "id": str(uuid.uuid4()), "phase": "vuln", "type": hit.get("type", "nuclei"),
                    "endpoint": hit.get("matched-at") or target_url, "detail": name,
                    "severity": severity,
                    "evidence": {"template_id": hit.get("template-id"), "matched_at": hit.get("matched-at"), "matcher": hit.get("matcher-name")},
                    "source": "nuclei_mcp",
                })
    except Exception as e:
        logger.warning("vuln_node: MCP connection failed â€” zero findings added: %s", e)

    return {**state, "findings": state["findings"] + findings, "phase": "vuln_done"}
