import asyncio
from typing import Dict, Any


async def http_probe(url: str, method: str = "GET") -> Dict[str, Any]:
    """Probe a URL and return mock HTTP response metadata.

    In production this would make a real HTTP request via httpx or similar.
    """
    await asyncio.sleep(0.3)

    return {
        "url": url,
        "method": method,
        "status": 200,
        "headers": {
            "Server": "nginx/1.24.0",
            "Content-Type": "text/html; charset=utf-8",
            "X-Powered-By": "PHP/8.2",
        },
        "body_head": "<!DOCTYPE html><html><head><title>Target</title></head>...",
        "tech_hints": ["nginx", "PHP", "jQuery 3.6"],
    }
