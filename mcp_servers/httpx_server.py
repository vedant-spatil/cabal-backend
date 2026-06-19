from fastmcp import FastMCP
import httpx, json

mcp = FastMCP("httpx-probe")

@mcp.tool()
async def http_probe(url: str, method: str = "GET") -> dict:
    """Probe an HTTP endpoint. Returns status, headers, tech hints."""
    async with httpx.AsyncClient(timeout=15, follow_redirects=True, verify=False) as c:
        r = await c.request(method, url,
        headers={"User-Agent": "Mozilla/5.0"})
        tech_hints = []
        if "X-Powered-By" in r.headers:
            tech_hints.append(r.headers["X-Powered-By"])
        if "Server" in r.headers:
            tech_hints.append(r.headers["Server"])
        return {
            "status": r.status_code,
            "headers": dict(r.headers),
            "body_head": r.text[:2000],
            "tech_hints": tech_hints,
        }

if __name__ == "__main__":
    mcp.run(transport="sse", host="0.0.0.0", port=8100)