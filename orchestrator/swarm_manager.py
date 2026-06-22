import asyncio
import uuid
import json
import logging
import ipaddress
from urllib.parse import urlparse
from socket import getaddrinfo, gaierror

from orchestrator.graph_builder import build_graph
from orchestrator.state import SwarmState
from db.neo4j_client import neo4j_client
from core.guardrail import guardrail
from urllib.parse import urlparse

logger = logging.getLogger(__name__)


def _validate_target_url(raw: str) -> str:
    import re
    value = raw.strip()
    value = re.sub(r'^(https?):/+', r'\1://', value)
    if not value.startswith(("http://", "https://")):
        value = "http://" + value
    parsed = urlparse(value.rstrip("/"))
    if parsed.scheme not in {"http", "https"}:
        raise ValueError("Only http and https URLs are allowed")
    if not parsed.hostname:
        raise ValueError("Target URL must include a hostname")
    host = parsed.hostname
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            raise ValueError("Private, loopback, link-local, reserved and multicast IPs are not allowed")
    except ValueError:
        pass
    try:
        getaddrinfo(host, None)
    except gaierror as exc:
        raise ValueError(f"DNS lookup failed for host '{host}'") from exc
    return parsed.geturl().rstrip("/")


class SwarmManager:
    def __init__(self):
        self.graph = build_graph()
        self.sessions: dict[str, asyncio.Task] = {}
        self.active_websockets: dict[str, list] = {}
        logger.info("SwarmManager initialized, graph compiled")

    async def send_event(self, scan_id: str, event_type: str, payload: dict):
        message = json.dumps({"type": event_type, "payload": payload})
        dead = []
        for ws in self.active_websockets.get(scan_id, []):
            try:
                await ws.send_text(message)
            except Exception:
                dead.append(ws)
        for ws in dead:
            ws_list = self.active_websockets.get(scan_id, [])
            if ws in ws_list:
                ws_list.remove(ws)

    async def start(self, target_url: str) -> str:
        normalized_url = _validate_target_url(target_url)
        scan_id = str(uuid.uuid4())
        guardrail.register_scope(scan_id, normalized_url)
        approved_host = urlparse(normalized_url).hostname or ""
        logger.info("Starting scan: scan_id=%s, target_url=%s", scan_id, normalized_url)
        initial: SwarmState = {
            "target_url": normalized_url,
            "scan_id": scan_id,
            "approved_host": approved_host,
            "phase": "recon",
            "findings": [],
            "endpoints": [],
            "mcp_available": False,
            "messages": [],
            "error": None,
        }
        task = asyncio.create_task(self._run_graph(scan_id, initial))
        self.sessions[scan_id] = task
        return scan_id

    async def _run_graph(self, scan_id: str, initial: SwarmState):
        try:
            prev_phase = initial["phase"]
            prev_finding_count = 0
            async for chunk in self.graph.astream(initial, config={"recursion_limit": 50}):
                for node_name, state in chunk.items():
                    if not isinstance(state, dict):
                        continue
                    current_phase = state.get("phase", prev_phase)
                    if current_phase != prev_phase:
                        await self.send_event(scan_id, "phase_change", {"from": prev_phase, "to": current_phase})
                        prev_phase = current_phase
                    await self.send_event(scan_id, "tool_result", {
                        "agent": node_name,
                        "tool": "stage",
                        "success": True,
                        "summary": f"{node_name} completed",
                    })
                    findings = state.get("findings", [])
                    for f in findings[prev_finding_count:]:
                        ftype = f.get("type", "")
                        if ftype == "report_summary":
                            continue
                        await self.send_event(scan_id, "finding_created", {
                            "severity": str(f.get("severity", "info")).upper(),
                            "vuln_type": ftype,
                            "endpoint": f.get("endpoint", "/"),
                            "description": str(f.get("detail", "")),
                            "confirmed": bool(f.get("confirmed", False)),
                            "evidence": f.get("evidence", {}),
                        })
                    prev_finding_count = len(findings)
                    if node_name == "persist":
                        try:
                            await self.send_event(scan_id, "graph_update", await neo4j_client.get_graph_data(scan_id))
                        except Exception as ge:
                            await self.send_event(scan_id, "scan_error", {"message": f"Graph serialization failed: {ge}"})
            await self.send_event(scan_id, "scan_complete", {})
        except asyncio.CancelledError:
            await self.send_event(scan_id, "scan_error", {"message": "Scan was stopped"})
        except Exception as e:
            await self.send_event(scan_id, "scan_error", {"message": str(e)})
        finally:
            self.sessions.pop(scan_id, None)

    async def stop(self, scan_id: str):
        if task := self.sessions.get(scan_id):
            task.cancel()


swarm_manager = SwarmManager()
