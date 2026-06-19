import logging
from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from pydantic import BaseModel
from orchestrator.swarm_manager import swarm_manager

logger = logging.getLogger(__name__)

router = APIRouter(tags=["scan"])


class StartScanRequest(BaseModel):
    target_url: str


@router.post("/api/scan/start")
async def start_scan(body: StartScanRequest):
    logger.info("POST /api/scan/start — target_url=%s", body.target_url)
    scan_id = await swarm_manager.start(body.target_url)
    logger.debug("Scan started: scan_id=%s", scan_id)
    return {"scan_id": scan_id}


@router.post("/api/scan/{scan_id}/stop")
async def stop_scan(scan_id: str):
    logger.info("POST /api/scan/%s/stop", scan_id)
    await swarm_manager.stop(scan_id)
    return {"status": "stopped", "scan_id": scan_id}


@router.websocket("/ws/session/{scan_id}")
async def websocket_session(websocket: WebSocket, scan_id: str):
    await websocket.accept()
    logger.info("WebSocket CONNECT: scan_id=%s", scan_id)
    if scan_id not in swarm_manager.active_websockets:
        swarm_manager.active_websockets[scan_id] = []
    swarm_manager.active_websockets[scan_id].append(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        logger.info("WebSocket DISCONNECT: scan_id=%s", scan_id)
    finally:
        ws_list = swarm_manager.active_websockets.get(scan_id, [])
        if websocket in ws_list:
            ws_list.remove(websocket)
        if not ws_list and scan_id in swarm_manager.active_websockets:
            del swarm_manager.active_websockets[scan_id]
