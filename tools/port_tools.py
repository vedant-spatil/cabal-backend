import asyncio
from typing import Dict, Any


async def port_scan(host: str, top_ports: int = 100) -> Dict[str, Any]:
    """Scan top ports on a host and return mock results.

    In production this would invoke naabu or a similar port scanner.
    """
    await asyncio.sleep(0.5)

    return {
        "host": host,
        "top_ports_scanned": top_ports,
        "open_ports": [
            {"port": 22, "protocol": "tcp", "service": "ssh"},
            {"port": 80, "protocol": "tcp", "service": "http"},
            {"port": 443, "protocol": "tcp", "service": "https"},
            {"port": 3306, "protocol": "tcp", "service": "mysql"},
        ],
    }
