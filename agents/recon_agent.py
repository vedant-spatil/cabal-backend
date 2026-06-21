"""
Recon Agent — direct MCP tool invocation (no LLM loop).

Tools used (recon-only servers):
  • httpx  → http_probe()   : probe target, detect tech + security headers
  • katana → web_crawl()    : discover endpoints / URLs
  • naabu  → port_scan()    : enumerate open ports

Output stored in state:
  • state["findings"]   — structured port + header findings
  • state["endpoints"]  — list of {url, method, params} for vuln agent
  • state["mcp_available"] — True if at least one server responded
"""
import logging
import uuid
from urllib.parse import urlparse

from langchain_mcp_adapters.client import MultiServerMCPClient
from orchestrator.state import SwarmState
from core.config import settings

logger = logging.getLogger(__name__)

# Security headers whose absence is a low-severity finding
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
    """Invoke a named MCP tool by calling it through the client's tool list."""
    try:
        tools = {t.name: t for t in await client.get_tools()}
        if name not in tools:
            logger.debug("recon_node: tool '%s' not available", name)
            return None
        result = await tools[name].ainvoke(args)
        return result
    except Exception as e:
        logger.warning("recon_node: tool '%s' failed: %s", name, e)
        return None


async def recon_node(state: SwarmState) -> SwarmState:
    target_url = state["target_url"]
    scan_id    = state["scan_id"]
    logger.info("recon_node: ENTER — target=%s", target_url)

    # Recon only loads httpx + katana + naabu (NOT sqli/nuclei — those are vuln tools)
    mcp_config = {
        "httpx":  {"url": settings.MCP_HTTPX_URL,  "transport": "sse"},
        "katana": {"url": settings.MCP_KATANA_URL,  "transport": "sse"},
        "naabu":  {"url": settings.MCP_NAABU_URL,   "transport": "sse"},
    }
    logger.debug("recon_node: MCP config servers=%s", list(mcp_config.keys()))

    findings:  list[dict] = []
    endpoints: list[dict] = []
    mcp_ok = False

    try:
        client = MultiServerMCPClient(mcp_config)

        # ── 1. HTTP Probe ────────────────────────────────────────────────────
        probe = await _call_tool(client, "http_probe", {"url": target_url})
        if probe:
            mcp_ok = True
            logger.debug("recon_node: http_probe OK — status=%s", probe.get("status"))

            # Detect technologies
            tech_hints = probe.get("tech_hints", [])
            if tech_hints:
                findings.append({
                    "id":       str(uuid.uuid4()),
                    "phase":    "recon",
                    "type":     "technology",
                    "endpoint": target_url,
                    "detail":   f"Detected: {', '.join(tech_hints)}",
                    "severity": "info",
                    "evidence": {"tech_hints": tech_hints},
                    "source":   "httpx",
                })

            # Check missing security headers
            headers_lower = {k.lower(): v for k, v in probe.get("headers", {}).items()}
            for h in SECURITY_HEADERS:
                if h not in headers_lower:
                    findings.append({
                        "id":       str(uuid.uuid4()),
                        "phase":    "recon",
                        "type":     "header_issue",
                        "endpoint": target_url,
                        "detail":   f"Missing security header: {h}",
                        "severity": "low",
                        "evidence": {"missing_header": h, "present_headers": list(headers_lower.keys())},
                        "source":   "httpx",
                    })

            # Root endpoint always counts as a discovered endpoint
            endpoints.append({
                "url":    target_url,
                "method": "GET",
                "params": [],
                "source": "httpx_probe",
            })

        # ── 2. Web Crawl ─────────────────────────────────────────────────────
        crawl = await _call_tool(client, "web_crawl", {"url": target_url})
        if crawl:
            mcp_ok = True
            raw_eps = crawl.get("endpoints", [])
            logger.debug("recon_node: web_crawl OK — discovered %d URL(s)", len(raw_eps))
            for ep in raw_eps:
                ep_url = ep.get("url") or ep.get("endpoint") or ""
                if not ep_url:
                    continue
                # Extract query param names for vuln agent
                from urllib.parse import urlparse, parse_qs
                qs = parse_qs(urlparse(ep_url).query)
                endpoints.append({
                    "url":    ep_url,
                    "method": ep.get("method", "GET"),
                    "params": list(qs.keys()),
                    "source": ep.get("source", "katana"),
                })

        # ── 3. Port Scan ─────────────────────────────────────────────────────
        host   = _parse_host(target_url)
        pscan  = await _call_tool(client, "port_scan", {"host": host, "top_ports": 100})
        if pscan:
            mcp_ok = True
            open_ports = pscan.get("open_ports", [])
            logger.debug("recon_node: port_scan OK — %d open port(s)", len(open_ports))
            for p in open_ports:
                port_num = p.get("port", 0)
                findings.append({
                    "id":       str(uuid.uuid4()),
                    "phase":    "recon",
                    "type":     "open_port",
                    "endpoint": f"{host}:{port_num}",
                    "port":     port_num,
                    "service":  p.get("service", ""),
                    "detail":   f"Port {port_num} open on {host}",
                    "severity": "info",
                    "evidence": {"port": port_num, "host": host},
                    "source":   pscan.get("source", "naabu"),
                })

    except Exception as e:
        logger.warning("recon_node: MCP connection failed — activating fallback: %s", e)
        mcp_ok = False

    # ── Fallback: no MCP → basic HTTP probe using httpx directly ─────────────
    if not mcp_ok:
        logger.warning("recon_node: all MCP servers unreachable — using direct httpx fallback")
        import httpx
        try:
            async with httpx.AsyncClient(timeout=10, follow_redirects=True, verify=False) as c:
                r = await c.get(target_url, headers={"User-Agent": "Cabal-Scanner/2.0"})

                tech_hints = []
                if "server" in r.headers:
                    tech_hints.append(r.headers["server"])
                if "x-powered-by" in r.headers:
                    tech_hints.append(r.headers["x-powered-by"])

                if tech_hints:
                    findings.append({
                        "id":       str(uuid.uuid4()),
                        "phase":    "recon",
                        "type":     "technology",
                        "endpoint": target_url,
                        "detail":   f"Detected (fallback): {', '.join(tech_hints)}",
                        "severity": "info",
                        "evidence": {"tech_hints": tech_hints},
                        "source":   "httpx_direct",
                    })

                headers_lower = {k.lower(): v for k, v in r.headers.items()}
                for h in SECURITY_HEADERS:
                    if h not in headers_lower:
                        findings.append({
                            "id":       str(uuid.uuid4()),
                            "phase":    "recon",
                            "type":     "header_issue",
                            "endpoint": target_url,
                            "detail":   f"Missing security header: {h}",
                            "severity": "low",
                            "evidence": {"missing_header": h},
                            "source":   "httpx_direct",
                        })

                endpoints.append({
                    "url":    target_url,
                    "method": "GET",
                    "params": [],
                    "source": "httpx_direct",
                })
                logger.info("recon_node: fallback httpx probe succeeded — status=%d", r.status_code)

        except Exception as fallback_err:
            logger.error("recon_node: fallback also failed: %s", fallback_err)
            state["error"] = f"recon fallback failed: {fallback_err}"

    state["findings"].extend(findings)
    state["endpoints"] = endpoints
    state["mcp_available"] = mcp_ok
    state["phase"] = "recon_done"

    logger.info(
        "recon_node: EXIT — findings=%d, endpoints=%d, mcp_available=%s",
        len(findings), len(endpoints), mcp_ok,
    )
    return state