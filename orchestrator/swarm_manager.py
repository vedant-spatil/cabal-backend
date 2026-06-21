import asyncio
import uuid
import json
import logging
from orchestrator.graph_builder import build_graph
from orchestrator.state import SwarmState
from db.neo4j_client import neo4j_client

logger = logging.getLogger(__name__)


class SwarmManager:
    def __init__(self):
        self.graph = build_graph()
        self.sessions: dict[str, asyncio.Task] = {}
        self.active_websockets: dict[str, list] = {}
        logger.info("SwarmManager initialized, graph compiled")

    # ── WebSocket helpers ─────────────────────────────────────────────────────

    async def send_event(self, scan_id: str, event_type: str, payload: dict):
        """Broadcast a WS event to all connected clients for a scan."""
        logger.debug("send_event: scan_id=%s, event_type=%s", scan_id, event_type)
        message = json.dumps({"type": event_type, "payload": payload})
        dead = []
        for ws in self.active_websockets.get(scan_id, []):
            try:
                await ws.send_text(message)
            except Exception:
                dead.append(ws)
        # Clean up dead sockets
        for ws in dead:
            ws_list = self.active_websockets.get(scan_id, [])
            if ws in ws_list:
                ws_list.remove(ws)

    # ── Scan lifecycle ────────────────────────────────────────────────────────

    async def start(self, target_url: str) -> str:
        # Normalize the target URL (e.g. fix single slash typo http:/ -> http://)
        import re
        normalized_url = target_url.strip()
        normalized_url = re.sub(r'^(https?):/+', r'\1://', normalized_url)
        if not normalized_url.startswith(("http://", "https://")):
            normalized_url = "http://" + normalized_url
        normalized_url = normalized_url.rstrip("/")

        scan_id = str(uuid.uuid4())[:8]
        logger.info("Starting scan: scan_id=%s, original_url=%s, normalized_url=%s", scan_id, target_url, normalized_url)
        initial: SwarmState = {
            "target_url":    normalized_url,
            "scan_id":       scan_id,
            "phase":         "recon",
            "findings":      [],
            "endpoints":     [],          # populated by recon_node
            "mcp_available": False,       # set True if any MCP server connects
            "messages":      [],
            "error":         None,
        }
        task = asyncio.create_task(self._run_graph(scan_id, initial))
        self.sessions[scan_id] = task
        return scan_id

    async def _run_graph(self, scan_id: str, initial: SwarmState):
        """
        Run the LangGraph using astream so we can observe state after every
        node and emit live WebSocket events for:
          • phase_change        — when the active phase changes
          • finding_created     — for each new vuln/port finding
          • graph_update        — current Neo4j graph snapshot
          • scan_complete / scan_error
        """
        try:
            logger.debug("_run_graph: streaming graph for scan_id=%s", scan_id)
            prev_phase = initial["phase"]
            prev_finding_count = 0

            async for chunk in self.graph.astream(
                initial, config={"recursion_limit": 50}
            ):
                # chunk is { node_name: state_dict }
                for node_name, state in chunk.items():
                    if not isinstance(state, dict):
                        continue

                    current_phase = state.get("phase", prev_phase)

                    # ── Phase change event ────────────────────────────────
                    if current_phase != prev_phase:
                        logger.debug("_run_graph: phase %s → %s", prev_phase, current_phase)
                        await self.send_event(scan_id, "phase_change", {
                            "from": prev_phase,
                            "to": current_phase,
                        })
                        prev_phase = current_phase

                    # ── Finding created events ────────────────────────────
                    findings = state.get("findings", [])
                    new_findings = findings[prev_finding_count:]
                    for f in new_findings:
                        ftype = f.get("type", "")
                        if ftype in ("report_summary",):
                            continue
                        detail = str(f.get("detail", ""))
                        severity = f.get("severity", "info").upper()

                        # Try to extract an endpoint from detail
                        import re
                        endpoint = "/"
                        m = re.search(r"(\/[^\s—]+)", detail)
                        if m:
                            endpoint = m.group(1).split("—")[0].strip()

                        logger.debug("_run_graph: finding_created — type=%s, severity=%s", ftype, severity)
                        await self.send_event(scan_id, "finding_created", {
                            "severity": severity,
                            "vuln_type": ftype,
                            "endpoint": endpoint,
                            "description": detail,
                        })
                    prev_finding_count = len(findings)

                    # ── Graph update event (after persist node) ───────────
                    if node_name == "persist":
                        try:
                            graph_data = await neo4j_client.get_graph_data(scan_id)
                            n_nodes = len(graph_data["nodes"])
                            n_links = len(graph_data["links"])
                            logger.info(
                                "_run_graph: graph_update — nodes=%d, links=%d (scan_id=%s)",
                                n_nodes, n_links, scan_id,
                            )
                            # Bug 3: log payload shape to catch serialization issues early
                            if n_nodes > 0 and n_links == 0:
                                logger.warning(
                                    "_run_graph: graph_update has nodes=%d but links=0 — "
                                    "possible relationship extraction bug in get_graph_data()",
                                    n_nodes,
                                )
                            await self.send_event(scan_id, "graph_update", graph_data)
                        except Exception as ge:
                            # Bug 10: never silently drop; tell the frontend something went wrong
                            logger.error(
                                "_run_graph: graph_update FAILED for scan_id=%s: %s",
                                scan_id, ge, exc_info=True,
                            )
                            await self.send_event(scan_id, "graph_error", {
                                "message": f"Graph serialization failed: {ge}"
                            })

            logger.info("_run_graph: scan complete for scan_id=%s", scan_id)
            await self.send_event(scan_id, "scan_complete", {})

        except asyncio.CancelledError:
            logger.info("_run_graph: scan cancelled for scan_id=%s", scan_id)
            await self.send_event(scan_id, "scan_error", {"message": "Scan was stopped"})
        except Exception as e:
            logger.warning("_run_graph: error for scan_id=%s: %s", scan_id, e, exc_info=True)
            await self.send_event(scan_id, "scan_error", {"message": str(e)})
        finally:
            # Clean up session entry so memory doesn't grow indefinitely
            self.sessions.pop(scan_id, None)
            logger.debug("_run_graph: session removed for scan_id=%s", scan_id)

    async def stop(self, scan_id: str):
        logger.info("Stopping scan: scan_id=%s", scan_id)
        if task := self.sessions.get(scan_id):
            task.cancel()
            # session will be cleaned up in the finally block of _run_graph
            logger.debug("Scan task cancelled: scan_id=%s", scan_id)


swarm_manager = SwarmManager()