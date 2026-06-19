import asyncio
from typing import Dict, Any


async def check_sqli(url: str, parameter: str) -> Dict[str, Any]:
    """Check a URL parameter for SQL injection vulnerabilities.

    In production this would use sqlmap or custom payloads.
    """
    await asyncio.sleep(0.4)

    return {
        "url": url,
        "parameter": parameter,
        "vulnerable": True,
        "findings": [
            {
                "type": "union_based",
                "payload": f"' UNION SELECT NULL,NULL,NULL-- -",
                "evidence": "HTTP 200 with additional column data in response",
            },
            {
                "type": "boolean_blind",
                "payload": f"' AND 1=1-- -",
                "evidence": "Response length differs between true/false conditions",
            },
        ],
    }
