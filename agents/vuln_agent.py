"""
Vulnerability Agent — evidence-driven SQLi, XSS and Nuclei checks.

Only creates a Finding if the MCP tool returns vulnerable==True or a
non-empty findings list.  If no endpoints were discovered by recon,
tries the target URL itself with a set of common parameters.
If MCP servers are unavailable, adds ZERO hardcoded findings.
"""
import logging
import uuid
from urllib.parse import urlparse, urlencode, urlunparse

from langchain_mcp_adapters.client import MultiServerMCPClient
from orchestrator.state import SwarmState
from core.config import settings

logger = logging.getLogger(__name__)

# Common parameters to try when recon found no parameterised endpoints
COMMON_PARAMS = ["q", "id", "search", "query", "page", "user", "name", "input"]


def _endpoints_to_test(state: SwarmState) -> list[dict]:
    """
    Return a deduplicated list of {url, params} to probe.
    If recon discovered no parameterised endpoints, fall back to
    appending common params to the root target.
    """
    eps = [e for e in state.get("endpoints", []) if e.get("params")]
    if eps:
        return eps

    # Fallback: probe root URL with common params one at a time
    target = state["target_url"].rstrip("/")
    return [{"url": f"{target}/", "params": COMMON_PARAMS, "method": "GET", "source": "fallback"}]


async def _call_tool(client: MultiServerMCPClient, name: str, args: dict) -> dict | None:
    try:
        tools = {t.name: t for t in await client.get_tools()}
        if name not in tools:
            logger.debug("vuln_node: tool '%s' not available", name)
            return None
        result = await tools[name].ainvoke(args)
        return result
    except Exception as e:
        logger.warning("vuln_node: tool '%s' failed: %s", name, e)
        return None


async def vuln_node(state: SwarmState) -> SwarmState:
    target_url = state["target_url"]
    logger.info("vuln_node: ENTER — target=%s", target_url)

    mcp_config = {
        "sqli":   {"url": settings.MCP_SQLI_URL,   "transport": "sse"},
        "nuclei": {"url": settings.MCP_NUCLEI_URL,  "transport": "sse"},
    }
    logger.debug("vuln_node: MCP config servers=%s", list(mcp_config.keys()))

    findings: list[dict] = []

    try:
        client     = MultiServerMCPClient(mcp_config)
        eps        = _endpoints_to_test(state)
        mcp_online = False

        # ── SQLi + XSS per endpoint ──────────────────────────────────────────
        for ep in eps:
            ep_url = ep.get("url", target_url)
            params = ep.get("params", [])

            for param in params:
                # SQL Injection
                sqli_result = await _call_tool(client, "check_sqli", {"url": ep_url, "parameter": param})
                if sqli_result is not None:
                    mcp_online = True
                    if sqli_result.get("vulnerable"):
                        for hit in sqli_result.get("findings", []):
                            logger.info("vuln_node: SQLi CONFIRMED — %s param=%s", ep_url, param)
                            findings.append({
                                "id":        str(uuid.uuid4()),
                                "phase":     "vuln",
                                "type":      "sqli",
                                "endpoint":  ep_url,
                                "parameter": param,
                                "detail":    f"SQL injection confirmed on {ep_url} parameter '{param}'",
                                "severity":  "critical",
                                "evidence":  {
                                    "payload":  hit.get("payload"),
                                    "target":   hit.get("target"),
                                    "evidence": hit.get("evidence"),
                                },
                                "source": "sqli_mcp",
                            })
                    else:
                        logger.debug("vuln_node: SQLi not vulnerable — %s param=%s", ep_url, param)

                # XSS
                xss_result = await _call_tool(client, "check_xss", {"url": ep_url, "parameter": param})
                if xss_result is not None:
                    mcp_online = True
                    if xss_result.get("vulnerable"):
                        for hit in xss_result.get("findings", []):
                            logger.info("vuln_node: XSS CONFIRMED — %s param=%s", ep_url, param)
                            findings.append({
                                "id":        str(uuid.uuid4()),
                                "phase":     "vuln",
                                "type":      "xss",
                                "endpoint":  ep_url,
                                "parameter": param,
                                "detail":    f"Reflected XSS confirmed on {ep_url} parameter '{param}'",
                                "severity":  "high",
                                "evidence":  {
                                    "payload":  hit.get("payload"),
                                    "target":   hit.get("target"),
                                    "evidence": hit.get("evidence"),
                                },
                                "source": "sqli_mcp",
                            })
                    else:
                        logger.debug("vuln_node: XSS not vulnerable — %s param=%s", ep_url, param)

        # ── Nuclei template scan ──────────────────────────────────────────────
        nuclei_result = await _call_tool(client, "run_nuclei", {"url": target_url})
        if nuclei_result is not None:
            mcp_online = True
            for hit in nuclei_result.get("findings", []):
                severity = (hit.get("info", {}).get("severity") or "medium").lower()
                name     = hit.get("info", {}).get("name") or hit.get("template-id", "nuclei-finding")
                logger.info("vuln_node: Nuclei finding — %s severity=%s", name, severity)
                findings.append({
                    "id":       str(uuid.uuid4()),
                    "phase":    "vuln",
                    "type":     hit.get("type", "nuclei"),
                    "endpoint": hit.get("matched-at") or target_url,
                    "detail":   name,
                    "severity": severity,
                    "evidence": {
                        "template_id": hit.get("template-id"),
                        "matched_at":  hit.get("matched-at"),
                        "matcher":     hit.get("matcher-name"),
                    },
                    "source": "nuclei_mcp",
                })

        if not mcp_online:
            logger.warning("vuln_node: no MCP tools responded — zero findings added (evidence-based policy)")

    except Exception as e:
        logger.warning("vuln_node: MCP connection failed — zero findings added: %s", e)

    state["findings"].extend(findings)
    state["phase"] = "vuln_done"
    logger.info("vuln_node: EXIT — new findings=%d (evidence-backed)", len(findings))
    return state
