import logging
from fastapi import APIRouter

logger = logging.getLogger(__name__)

router = APIRouter(tags=["health"])

@router.get("/health")
async def health_check():
    logger.debug("GET /health hit")
    return {"status": "ok", "service": "cabal-backend"}
