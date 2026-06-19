from fastmcp import FastMCP
import asyncio, json

mcp = FastMCP("naabu-portscan")

@mcp.tool()
async def port_scan(host: str, top_ports: int = 100) -> dict:
    """Scan top N ports on host using naabu."""
    cmd = ["naabu", "-host", host, "-top-ports", str(top_ports), "-silent", "-json"]
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )

    stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=60)
    open_ports = []
    for line in stdout.decode().splitlines():
        try:
            obj = json.loads(line)
            open_ports.append({"port": obj["port"], "host": obj["host"]})
        except Exception:
            pass

    return {"host": host, "open_ports": open_ports}

if __name__ == "__main__":
    mcp.run(transport="sse", host="0.0.0.0", port=8101)