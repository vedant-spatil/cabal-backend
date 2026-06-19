import logging
from neo4j import AsyncGraphDatabase
from core.config import settings

logger = logging.getLogger(__name__)

class Neo4jClient:
    def __init__(self):
        self.driver = AsyncGraphDatabase.driver(
            settings.NEO4J_URI,
            auth=(settings.NEO4J_USER, settings.NEO4J_PASSWORD),
        )
        logger.info("Neo4jClient initialized: uri=%s, user=%s", settings.NEO4J_URI, settings.NEO4J_USER)

    async def close(self):
        await self.driver.close()

    async def create_target(self, url: str, scan_id: str) -> None:
        logger.debug("create_target: url=%s, scan_id=%s", url, scan_id)
        async with self.driver.session() as s:
            await s.run(
                """MERGE (t:Target {url: $url})
                SET t.scan_id = $scan_id, t.scanned_at = datetime()
                """, url=url, scan_id=scan_id)

    async def add_port(self, target_url: str, port: int, service: str = "") -> None:
        logger.debug("add_port: target=%s, port=%d, service=%s", target_url, port, service)
        async with self.driver.session() as s:
            await s.run(
            """MATCH (t:Target {url: $url})
            MERGE (p:Port {number: $port})-[:BELONGS_TO]->(t)
            SET p.service = $service
            MERGE (t)-[:HAS_PORT]->(p)
            """, url=target_url, port=port, service=service)

    async def add_finding(self, target_url: str, endpoint: str, severity: str, vuln_type: str, description: str) -> str:
        logger.debug("add_finding: target=%s, endpoint=%s, severity=%s, type=%s", target_url, endpoint, severity, vuln_type)
        async with self.driver.session() as s:
            result = await s.run(
            """MATCH (t:Target {url: $url})
            MERGE (e:Endpoint {path: $endpoint})-[:OF]->(t)
            CREATE (f:Finding {
            severity: $severity, vuln_type: $vuln_type,
            description: $desc, confirmed: false,
            created_at: datetime()
            })
            MERGE (e)-[:HAS_FINDING]->(f)
            MERGE (t)-[:HAS_FINDING]->(f)
            RETURN elementId(f) as fid
            """, url=target_url, endpoint=endpoint, severity=severity, vuln_type=vuln_type, desc=description)
            record = await result.single()
            return record["fid"]
        
    async def get_graph_data(self, scan_id: str) -> dict:
        logger.debug("get_graph_data: scan_id=%s", scan_id)
        async with self.driver.session() as s:
            result = await s.run(
                """MATCH (t:Target {scan_id: $sid})
                OPTIONAL MATCH (t)-[r]-(n)
                RETURN t, r, n
                """, sid=scan_id)
            nodes, links = [], []
            seen = set()
            async for record in result:
                for node in [record["t"], record["n"]]:
                    if node and node.element_id not in seen:
                        seen.add(node.element_id)
                        nodes.append({"id": node.element_id,
                            "label": list(node.labels)[0],
                            "props": dict(node)})
                if record["r"]:
                    links.append({"source": record["r"].start_node.element_id,
                        "target": record["r"].end_node.element_id,
                        "type": record["r"].type})
            return {"nodes": nodes, "links": links}

neo4j_client = Neo4jClient()
