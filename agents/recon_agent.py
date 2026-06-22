import logging
import uuid
from urllib.parse import urlparse, parse_qs

from langchain_mcp_adapters.client import MultiServerMCPClient
from orchestrator.state import SwarmState
from core.config import settings

logger = logging.getLogger(__name__)

SECURITY_HEADERS = [
    "strict-transport-security",
    "x-content-type-options",
    "x-frame-options",
    "content-security-policy",
    "permissions-policy",
]


def _parse_host(url: str) -> str:
    try:
        return urlparse(url).hostname or url
    except Exception:
        return url


async def _call_tool(client: MultiServerMCPClient, name: str, args: dict) -> dict | None:
    try:
        tools = {t.name: t for t in await client.get_tools()}
        if name not in tools:
            return None
        return await tools[name].ainvoke(args)
    except Exception as e:
        logger.warning("recon_node: tool '%s' failed: %s", name, e)
        return None


def _as_dict(result):
    if isinstance(result, dict):
        return result
    if isinstance(result, list):
        if result and isinstance(result[0], dict):
            return result[0]
        return {"items": result}
    return {}


def _normalize_mapping(value):
    if isinstance(value, dict):
        return value
    if isinstance(value, list):
        return {"items": value}
    return {}


async def recon_node(state: SwarmState) -> SwarmState:
    target_url = state["target_url"]
    scan_id = state["scan_id"]
    approved_host = state.get("approved_host", "")
    mcp_config = {
        "httpx": {"url": settings.MCP_HTTPX_URL, "transport": "sse"},
        "katana": {"url": settings.MCP_KATANA_URL, "transport": "sse"},
        "naabu": {"url": settings.MCP_NAABU_URL, "transport": "sse"},
    }
    findings, endpoints = [], []
    mcp_ok = False

    try:
        client = MultiServerMCPClient(mcp_config)
        probe = _as_dict(await _call_tool(client, "http_probe", {"url": target_url, "approved_host": approved_host}))
        if probe:
            mcp_ok = True
            tech_hints = probe.get("tech_hints", [])
            if tech_hints:
                findings.append({
                    "id": str(uuid.uuid4()), "phase": "recon", "type": "technology",
                    "endpoint": target_url, "detail": f"Detected: {', '.join(tech_hints)}",
                    "severity": "info", "evidence": {"tech_hints": tech_hints}, "source": "httpx",
                })
            headers_lower = {k.lower(): v for k, v in probe.get("headers", {}).items()}
            for h in SECURITY_HEADERS:
                if h not in headers_lower:
                    findings.append({
                        "id": str(uuid.uuid4()), "phase": "recon", "type": "header_issue",
                        "endpoint": target_url, "detail": f"Missing security header: {h}",
                        "severity": "low", "evidence": {"missing_header": h, "present_headers": list(headers_lower.keys())},
                        "source": "httpx",
                    })
            endpoints.append({"url": target_url, "method": "GET", "params": [], "source": "httpx_probe"})

        crawl = _as_dict(await _call_tool(client, "web_crawl", {"url": target_url, "approved_host": approved_host}))
        if crawl:
            mcp_ok = True
            for ep in crawl.get("endpoints", []):
                if not isinstance(ep, dict):
                    continue
                ep_url = ep.get("url") or ""
                if not ep_url:
                    continue
                qs = parse_qs(urlparse(ep_url).query)
                endpoints.append({"url": ep_url, "method": ep.get("method", "GET"), "params": list(qs.keys()), "source": ep.get("source", "katana")})

        host = _parse_host(target_url)
        pscan = _as_dict(await _call_tool(client, "port_scan", {"host": host, "top_ports": 100, "approved_host": approved_host}))
        if pscan:
            mcp_ok = True
            if pscan.get("source") == "unavailable":
                findings.append({
                    "id": str(uuid.uuid4()), "phase": "recon", "type": "port_scan_unavailable",
                    "endpoint": target_url, "detail": pscan.get("error", "Port scanner unavailable"),
                    "severity": "medium", "evidence": {"source": pscan.get("source"), "error": pscan.get("error")},
                    "source": "naabu",
                })
            for p in pscan.get("open_ports", []):
                port_num = p.get("port", 0)
                findings.append({
                    "id": str(uuid.uuid4()), "phase": "recon", "type": "open_port",
                    "endpoint": f"{host}:{port_num}", "port": port_num, "service": p.get("service", ""),
                    "detail": f"Port {port_num} open on {host}", "severity": "info",
                    "evidence": {"port": port_num, "host": host}, "source": pscan.get("source", "naabu"),
                })
    except Exception as e:
        logger.warning("recon_node: MCP connection failed â€” activating fallback: %s", e)
        mcp_ok = False

    if not mcp_ok:
        import httpx
        try:
            async with httpx.AsyncClient(timeout=10, follow_redirects=True, verify=settings.VERIFY_SSL) as c:
                r = await c.get(target_url, headers={"User-Agent": "Cabal-Scanner/2.0"})
                tech_hints = []
                if "server" in r.headers:
                    tech_hints.append(r.headers["server"])
                if "x-powered-by" in r.headers:
                    tech_hints.append(r.headers["x-powered-by"])
                if tech_hints:
                    findings.append({
                        "id": str(uuid.uuid4()), "phase": "recon", "type": "technology",
                        "endpoint": target_url, "detail": f"Detected (fallback): {', '.join(tech_hints)}",
                        "severity": "info", "evidence": {"tech_hints": tech_hints}, "source": "httpx_direct",
                    })
                headers_lower = {k.lower(): v for k, v in r.headers.items()}
                for h in SECURITY_HEADERS:
                    if h not in headers_lower:
                        findings.append({
                            "id": str(uuid.uuid4()), "phase": "recon", "type": "header_issue",
                            "endpoint": target_url, "detail": f"Missing security header: {h}",
                            "severity": "low", "evidence": {"missing_header": h}, "source": "httpx_direct",
                        })
                endpoints.append({"url": target_url, "method": "GET", "params": [], "source": "httpx_direct"})
        except Exception as fallback_err:
            state["error"] = f"recon fallback failed: {fallback_err}"

    state["findings"].extend(findings)
    state["endpoints"] = endpoints
    state["mcp_available"] = mcp_ok
    state["phase"] = "recon_done"
    return state
