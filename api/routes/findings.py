import logging
from fastapi import APIRouter
from db.neo4j_client import neo4j_client

logger = logging.getLogger(__name__)

router = APIRouter(tags=["findings"])


@router.get("/api/findings/{scan_id}")
async def get_findings(scan_id: str):
    logger.info("GET /api/findings/%s", scan_id)
    findings = await neo4j_client.get_findings(scan_id)
    logger.debug("GET /api/findings/%s returning %d findings", scan_id, len(findings))
    return {"scan_id": scan_id, "findings": findings}


@router.delete("/api/scan/{scan_id}")
async def delete_scan(scan_id: str):
    logger.info("DELETE /api/scan/%s", scan_id)
    await neo4j_client.delete_scan(scan_id)
    return {"status": "deleted", "scan_id": scan_id}
