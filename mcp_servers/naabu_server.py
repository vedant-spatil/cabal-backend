from fastmcp import FastMCP
import asyncio, json

mcp = FastMCP("naabu-portscan")

@mcp.tool()
async def port_scan(host: str, top_ports: int = 100, approved_host: str = "") -> dict:
    """Scan top N ports on host using naabu. Falls back gracefully if naabu binary is not installed."""
    cmd = ["naabu", "-host", host, "-top-ports", str(top_ports), "-silent", "-json"]
    try:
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
        return {"host": host, "open_ports": open_ports, "source": "naabu"}

    except FileNotFoundError:
        # naabu binary not installed — return graceful fallback
        return {
            "host": host,
            "open_ports": [],
            "source": "unavailable",
            "error": "naabu binary not found. Install naabu or run via Docker.",
        }
    except asyncio.TimeoutError:
        return {
            "host": host,
            "open_ports": [],
            "source": "timeout",
            "error": f"naabu timed out scanning {host}",
        }
    except Exception as e:
        return {
            "host": host,
            "open_ports": [],
            "source": "error",
            "error": str(e),
        }

if __name__ == "__main__":
    mcp.run(transport="sse", host="0.0.0.0", port=8101)
