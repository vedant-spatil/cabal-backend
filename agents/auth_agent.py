import logging
import uuid
from langchain_mcp_adapters.client import MultiServerMCPClient
from orchestrator.state import SwarmState
from core.config import settings

logger = logging.getLogger(__name__)
AUTH_PATHS = ["/admin", "/admin/", "/dashboard", "/cpanel", "/wp-admin", "/manage"]
REQUIRED_COOKIE_FLAGS = ["secure", "httponly", "samesite"]
AUTH_HEADERS = {
    "strict-transport-security": "HSTS not set",
    "x-frame-options": "X-Frame-Options not set",
    "content-security-policy": "Content-Security-Policy not set",
}


async def _call_tool(client: MultiServerMCPClient, name: str, args: dict) -> dict | None:
    try:
        tools = {t.name: t for t in await client.get_tools()}
        if name not in tools:
            return None
        return await tools[name].ainvoke(args)
    except Exception as e:
        logger.warning("auth_node: tool '%s' failed: %s", name, e)
        return None


def _as_dict(result):
    if isinstance(result, dict):
        return result
    if isinstance(result, list):
        if result and isinstance(result[0], dict):
            return result[0]
        return {"items": result}
    return {}


def _check_cookie_flags(set_cookie_header: str) -> list[str]:
    lower = set_cookie_header.lower()
    return [f for f in REQUIRED_COOKIE_FLAGS if f not in lower]


async def auth_node(state: SwarmState) -> SwarmState:
    target_url = state["target_url"].rstrip("/")
    approved_host = state.get("approved_host", "")
    mcp_config = {"httpx": {"url": settings.MCP_HTTPX_URL, "transport": "sse"}}
    findings = []
    try:
        client = MultiServerMCPClient(mcp_config)
        root_probe = _as_dict(await _call_tool(client, "http_probe", {"url": target_url, "approved_host": approved_host}))
        if root_probe:
            headers_lower = {k.lower(): v for k, v in root_probe.get("headers", {}).items()}
            for header, issue in AUTH_HEADERS.items():
                if header not in headers_lower:
                    findings.append({
                        "id": str(uuid.uuid4()), "phase": "auth", "type": "missing_header",
                        "endpoint": target_url, "detail": issue, "severity": "medium",
                        "evidence": {"missing_header": header, "present_headers": list(headers_lower.keys())},
                        "source": "httpx_mcp",
                    })
            set_cookie = headers_lower.get("set-cookie", "")
            if set_cookie:
                for flag in _check_cookie_flags(set_cookie):
                    findings.append({
                        "id": str(uuid.uuid4()), "phase": "auth", "type": "session_issue",
                        "endpoint": target_url, "detail": f"Session cookie missing '{flag}' flag",
                        "severity": "medium",
                        "evidence": {"set_cookie_header": set_cookie[:200], "missing_flag": flag},
                        "source": "httpx_mcp",
                    })
        for path in AUTH_PATHS:
            probe_url = f"{target_url}{path}"
            path_probe = _as_dict(await _call_tool(client, "http_probe", {"url": probe_url, "approved_host": approved_host}))
            if not path_probe:
                continue
            status = path_probe.get("status", 0)
            if status == 200:
                findings.append({
                    "id": str(uuid.uuid4()), "phase": "auth", "type": "exposed_admin",
                    "endpoint": probe_url, "detail": f"Admin/protected path accessible without authentication: {probe_url} returned HTTP {status}",
                    "severity": "critical",
                    "evidence": {"url": probe_url, "status": status, "body_head": path_probe.get("body_head", "")[:300]},
                    "source": "httpx_mcp",
                })
    except Exception as e:
        logger.warning("auth_node: MCP connection failed â€” zero findings added: %s", e)

    return {**state, "findings": state["findings"] + findings, "phase": "auth_done"}
