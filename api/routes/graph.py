import logging
from fastapi import APIRouter, Depends
from db.neo4j_client import neo4j_client
from core.auth import require_auth

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/graph", tags=["graph"])


@router.get("/{scan_id}")
async def get_graph(scan_id: str, _=Depends(require_auth)):
    logger.info("GET /graph/%s", scan_id)
    data = await neo4j_client.get_graph_data(scan_id)
    logger.debug("Graph data: %d nodes, %d links", len(data.get('nodes', [])), len(data.get('links', [])))
    return data