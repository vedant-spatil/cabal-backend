from fastmcp import FastMCP
import asyncio, json

mcp = FastMCP("nuclei-lite")

@mcp.tool()
async def run_nuclei(url: str, severity: str = "medium,high,critical") -> dict:
    """Run nuclei templates against a URL (lite — no intrusive checks)."""
    cmd = ["nuclei", "-u", url, "-severity", severity, "-silent", "-json", "-timeout", "10","-rl", "10", "-tags", "misconfig,exposure,cve"]
    proc = await asyncio.create_subprocess_exec(*cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=120)
    findings = []

    for line in stdout.decode().splitlines():
        try:
            findings.append(json.loads(line))
        except Exception:
            pass
            
    return {"url": url, "findings": findings, "count": len(findings)}

if __name__ == "__main__":
    mcp.run(transport="sse", host="0.0.0.0", port=8103)