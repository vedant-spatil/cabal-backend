import logging
from fastapi import APIRouter

logger = logging.getLogger(__name__)

router = APIRouter(tags=["findings"])


@router.get("/api/findings/{scan_id}")
async def get_findings(scan_id: str):
    """Return findings for a scan. Currently returns mock data."""
    logger.info("GET /api/findings/%s", scan_id)
    mock_findings = [
        {
            "endpoint": f"https://target.example.com/login",
            "severity": "high",
            "vuln_type": "sqli",
            "description": "SQL injection via username parameter",
            "confirmed": False,
        },
        {
            "endpoint": f"https://target.example.com/search",
            "severity": "medium",
            "vuln_type": "xss",
            "description": "Reflected XSS in search query parameter",
            "confirmed": False,
        },
    ]
    return {"scan_id": scan_id, "findings": mock_findings}
