import asyncio
from typing import Dict, Any


async def check_xss(url: str, parameter: str) -> Dict[str, Any]:
    """Check a URL parameter for cross-site scripting vulnerabilities.

    In production this would inject XSS payloads and inspect the response.
    """
    await asyncio.sleep(0.4)

    return {
        "url": url,
        "parameter": parameter,
        "vulnerable": True,
        "findings": [
            {
                "type": "reflected",
                "payload": '<script>alert("XSS")</script>',
                "evidence": "Payload reflected unescaped in HTML body",
            },
            {
                "type": "dom_based",
                "payload": "javascript:alert(document.cookie)",
                "evidence": "Payload executed via document.location sink",
            },
        ],
    }
