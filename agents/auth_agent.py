"""
Authentication Agent — evidence-driven header, cookie and access control checks.

Uses the httpx MCP tool to probe the target's auth surfaces:
  • /admin, /login, /dashboard — check if they are publicly accessible (200 without creds)
  • Response headers — Strict-Transport-Security, X-Frame-Options, CSP
  • Set-Cookie flags — Secure, HttpOnly, SameSite

Only creates a Finding if real evidence is collected from the HTTP response.
If MCP is unavailable, adds ZERO hardcoded findings.
"""
import logging
import uuid

from langchain_mcp_adapters.client import MultiServerMCPClient
from orchestrator.state import SwarmState
from core.config import settings

logger = logging.getLogger(__name__)

# Paths that should require authentication
AUTH_PATHS = ["/admin", "/admin/", "/dashboard", "/cpanel", "/wp-admin", "/manage"]

# Cookie flags to check
REQUIRED_COOKIE_FLAGS = ["secure", "httponly", "samesite"]

# Auth-related headers
AUTH_HEADERS = {
    "strict-transport-security": "HSTS not set — connections may be downgraded to HTTP",
    "x-frame-options": "X-Frame-Options not set — site may be vulnerable to Clickjacking",
    "content-security-policy": "Content-Security-Policy not set — XSS risk increased",
}


async def _call_tool(client: MultiServerMCPClient, name: str, args: dict) -> dict | None:
    try:
        tools = {t.name: t for t in await client.get_tools()}
        if name not in tools:
            logger.debug("auth_node: tool '%s' not available", name)
            return None
        result = await tools[name].ainvoke(args)
        return result
    except Exception as e:
        logger.warning("auth_node: tool '%s' failed: %s", name, e)
        return None


def _check_cookie_flags(set_cookie_header: str) -> list[str]:
    """Return list of missing flags from a Set-Cookie header value."""
    lower = set_cookie_header.lower()
    return [f for f in REQUIRED_COOKIE_FLAGS if f not in lower]


async def auth_node(state: SwarmState) -> SwarmState:
    target_url = state["target_url"].rstrip("/")
    logger.info("auth_node: ENTER — target=%s", target_url)

    mcp_config = {
        "httpx": {"url": settings.MCP_HTTPX_URL, "transport": "sse"},
    }

    findings: list[dict] = []
    mcp_online = False

    try:
        client = MultiServerMCPClient(mcp_config)

        # ── 1. Probe root for auth headers + cookies ─────────────────────────
        root_probe = await _call_tool(client, "http_probe", {"url": target_url})
        if root_probe is not None:
            mcp_online = True
            headers_lower = {k.lower(): v for k, v in root_probe.get("headers", {}).items()}

            # Check auth-related response headers
            for header, issue in AUTH_HEADERS.items():
                if header not in headers_lower:
                    logger.info("auth_node: missing header '%s' on %s", header, target_url)
                    findings.append({
                        "id":       str(uuid.uuid4()),
                        "phase":    "auth",
                        "type":     "missing_header",
                        "endpoint": target_url,
                        "detail":   issue,
                        "severity": "medium",
                        "evidence": {
                            "missing_header":  header,
                            "present_headers": list(headers_lower.keys()),
                        },
                        "source": "httpx_mcp",
                    })

            # Check cookie flags
            set_cookie = headers_lower.get("set-cookie", "")
            if set_cookie:
                missing_flags = _check_cookie_flags(set_cookie)
                for flag in missing_flags:
                    logger.info("auth_node: cookie missing '%s' flag on %s", flag, target_url)
                    findings.append({
                        "id":       str(uuid.uuid4()),
                        "phase":    "auth",
                        "type":     "session_issue",
                        "endpoint": target_url,
                        "detail":   f"Session cookie missing '{flag}' flag",
                        "severity": "medium",
                        "evidence": {
                            "set_cookie_header": set_cookie[:200],
                            "missing_flag":      flag,
                        },
                        "source": "httpx_mcp",
                    })

        # ── 2. Probe admin/protected paths for unauthenticated access ─────────
        for path in AUTH_PATHS:
            probe_url  = f"{target_url}{path}"
            path_probe = await _call_tool(client, "http_probe", {"url": probe_url})
            if path_probe is None:
                continue
            mcp_online = True
            status = path_probe.get("status", 0)
            # 200 without authentication challenge = exposed admin surface
            if status == 200:
                logger.info("auth_node: unprotected path found — %s (status %d)", probe_url, status)
                findings.append({
                    "id":       str(uuid.uuid4()),
                    "phase":    "auth",
                    "type":     "exposed_admin",
                    "endpoint": probe_url,
                    "detail":   f"Admin/protected path accessible without authentication: {probe_url} returned HTTP {status}",
                    "severity": "critical",
                    "evidence": {
                        "url":    probe_url,
                        "status": status,
                        "body_head": path_probe.get("body_head", "")[:300],
                    },
                    "source": "httpx_mcp",
                })
            elif status in (401, 403):
                logger.debug("auth_node: %s is properly protected (status %d)", probe_url, status)
            else:
                logger.debug("auth_node: %s returned status %d — skipping", probe_url, status)

        if not mcp_online:
            logger.warning("auth_node: httpx MCP server not reachable — zero findings added (evidence-based policy)")

    except Exception as e:
        logger.warning("auth_node: MCP connection failed — zero findings added: %s", e)

    state["findings"].extend(findings)
    state["phase"] = "auth_done"
    logger.info("auth_node: EXIT — new findings=%d (evidence-backed)", len(findings))
    return state
