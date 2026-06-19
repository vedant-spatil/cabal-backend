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
        self.sessions = {}
        self.active_websockets: dict[str, list] = {}
        logger.info("SwarmManager initialized, graph compiled")

    async def send_event(self, scan_id: str, event_type: str, payload: dict):
        """Broadcast a WS event to all connected clients for a scan."""
        logger.debug("send_event: scan_id=%s, event_type=%s", scan_id, event_type)
        message = json.dumps({"type": event_type, "payload": payload})
        for ws in self.active_websockets.get(scan_id, []):
            try:
                await ws.send_text(message)
            except Exception:
                pass

    async def start(self, target_url: str) -> str:
        scan_id = str(uuid.uuid4())[:8]
        logger.info("Starting scan: scan_id=%s, target_url=%s", scan_id, target_url)
        initial: SwarmState = {
            "target_url": target_url,
            "scan_id": scan_id,
            "phase": "recon",
            "findings": [],
            "graph_nodes": [],
            "messages": [],
            "error": None,
        }
        task = asyncio.create_task(self._run_graph(scan_id, initial))
        self.sessions[scan_id] = task
        return scan_id

    async def _run_graph(self, scan_id: str, initial: SwarmState):
        """Run the LangGraph and emit WS events for each phase."""
        try:
            logger.debug("_run_graph: invoking graph for scan_id=%s", scan_id)
            result = await self.graph.ainvoke(
                initial, config={"recursion_limit": 50}
            )
            logger.debug("_run_graph: graph completed for scan_id=%s", scan_id)
            await self.send_event(scan_id, "scan_complete", {})
        except Exception as e:
            logger.warning("_run_graph: error for scan_id=%s: %s", scan_id, e)
            await self.send_event(scan_id, "scan_error", {"message": str(e)})

    async def stop(self, scan_id: str):
        logger.info("Stopping scan: scan_id=%s", scan_id)
        if task := self.sessions.get(scan_id):
            task.cancel()
            del self.sessions[scan_id]
            logger.debug("Scan task cancelled and removed: scan_id=%s", scan_id)


swarm_manager = SwarmManager()