"""
Persist Agent — write all accumulated findings from SwarmState into Neo4j.

Reads structured finding fields directly (endpoint, severity, vuln_type, evidence)
instead of using regex on free-text strings. Retains regex fallback for any
legacy string-based findings that arrive without explicit fields.
"""
import logging
import re
from orchestrator.state import SwarmState
from db.neo4j_client import neo4j_client

logger = logging.getLogger(__name__)


def _normalize_severity(s: str) -> str:
    """Ensure severity is one of CRITICAL / HIGH / MEDIUM / LOW / INFO."""
    mapping = {
        "critical": "CRITICAL",
        "high":     "HIGH",
        "medium":   "MEDIUM",
        "low":      "LOW",
        "info":     "INFO",
        "informational": "INFO",
    }
    return mapping.get(str(s).lower().strip(), "INFO")


def _extract_endpoint(finding: dict) -> str:
    """
    Return an endpoint path/URL from a finding.
    Prefers the explicit 'endpoint' field; falls back to regex on 'detail'.
    """
    ep = finding.get("endpoint", "")
    if ep:
        return ep
    # Legacy fallback: try to extract path from free-text detail
    detail = str(finding.get("detail", ""))
    m = re.search(r"(\/[^\s—]+)", detail)
    if m:
        return m.group(1).split("—")[0].strip()
    return "/"


def _extract_port_findings(findings: list) -> list[dict]:
    """Return port dicts from findings that have type='open_port'."""
    ports = []
    for f in findings:
        if f.get("type") != "open_port":
            continue
        # Prefer explicit port field set by the new recon agent
        if "port" in f:
            ports.append({
                "port":    int(f["port"]),
                "service": f.get("service", ""),
            })
            continue
        # Legacy regex fallback
        detail = f.get("detail", "")
        m = re.search(r"Port\s+(\d+)\s+\((\w+)\)", detail, re.IGNORECASE)
        if m:
            ports.append({"port": int(m.group(1)), "service": m.group(2).lower()})
        else:
            m2 = re.search(r"Port\s+(\d+)", detail, re.IGNORECASE)
            if m2:
                ports.append({"port": int(m2.group(1)), "service": ""})
    return ports


def _extract_vuln_findings(findings: list) -> list[dict]:
    """
    Return structured vuln/auth finding dicts ready for Neo4j.
    Reads explicit fields where available; falls back to legacy parsing.
    """
    type_map = {
        "sqli":            "sqli",
        "xss":             "xss",
        "exposed_admin":   "auth",
        "weak_credentials":"auth",
        "session_issue":   "auth",
        "missing_header":  "auth",
        "recon_result":    "info",
        "header_issue":    "info",
        "technology":      "info",
        "nuclei":          "nuclei",
    }
    skip_types = {"open_port", "report_summary"}

    results = []
    for f in findings:
        ftype = f.get("type", "")
        if ftype in skip_types:
            continue

        results.append({
            "endpoint":    _extract_endpoint(f),
            "severity":    _normalize_severity(f.get("severity", "info")),
            "vuln_type":   type_map.get(ftype, ftype),
            "description": str(f.get("detail", "")),
            "evidence":    str(f.get("evidence", "")),
            "parameter":   f.get("parameter", ""),
            "source":      f.get("source", ""),
        })
    return results


async def persist_node(state: SwarmState) -> SwarmState:
    """Persist all accumulated findings from SwarmState into Neo4j."""
    target_url = state["target_url"]
    scan_id    = state["scan_id"]
    findings   = state.get("findings", [])

    logger.info("persist_node entered")
    logger.info("Findings received: %d", len(findings))

    try:
        # 1. Create Target node
        logger.info("Creating Target node for url=%s, scan_id=%s", target_url, scan_id)
        await neo4j_client.create_target(target_url, scan_id)

        # 2. Persist Port nodes
        ports = _extract_port_findings(findings)
        logger.info("Creating %d Port nodes", len(ports))
        for i, p in enumerate(ports):
            logger.info("Persisting port %d", i)
            logger.debug("%s", p)
            try:
                await neo4j_client.add_port(target_url, p["port"], p["service"])
            except Exception as pe:
                logger.exception("Failed while persisting port %d", i)

        # 3. Persist Finding nodes
        vulns = _extract_vuln_findings(findings)
        logger.info("Creating %d Finding nodes", len(vulns))
        for i, v in enumerate(vulns):
            logger.info("Persisting finding %d", i)
            logger.debug("%s", v)
            try:
                await neo4j_client.add_finding(
                    target_url,
                    endpoint=v["endpoint"],
                    severity=v["severity"],
                    vuln_type=v["vuln_type"],
                    description=v["description"],
                )
            except Exception as fe:
                logger.exception("Failed while persisting finding %d", i)

        logger.info(
            "persist_node finished successfully: persisted Target + %d ports + %d findings",
            len(ports), len(vulns),
        )

    except Exception as e:
        logger.exception("persist_node: Critical failure in main persistence block: %s", e)
        state["error"] = f"persist_node critical failure: {e}"

    state["phase"] = "persist_done"
    return state
