import logging
from neo4j import AsyncGraphDatabase
from neo4j.time import DateTime as Neo4jDateTime, Date as Neo4jDate, Time as Neo4jTime, Duration as Neo4jDuration
from core.config import settings

logger = logging.getLogger(__name__)


def _serialize_props(props: dict) -> dict:
    """
    Convert Neo4j temporal types to ISO-8601 strings so FastAPI /
    json.dumps can serialize them without errors.
    Handles: neo4j.time.DateTime, Date, Time, Duration, and nested structures.
    """
    out = {}
    for k, v in props.items():
        if isinstance(v, Neo4jDateTime):
            out[k] = v.isoformat()
        elif isinstance(v, Neo4jDate):
            out[k] = v.isoformat()
        elif isinstance(v, Neo4jTime):
            out[k] = v.isoformat()
        elif isinstance(v, Neo4jDuration):
            out[k] = str(v)
        elif isinstance(v, dict):
            out[k] = _serialize_props(v)
        elif isinstance(v, list):
            out[k] = [_serialize_props(i) if isinstance(i, dict) else i for i in v]
        else:
            out[k] = v
    return out


class Neo4jClient:
    def __init__(self):
        self.driver = AsyncGraphDatabase.driver(
            settings.NEO4J_URI,
            auth=(settings.NEO4J_USER, settings.NEO4J_PASSWORD),
        )
        logger.info("Neo4jClient initialized: uri=%s, user=%s", settings.NEO4J_URI, settings.NEO4J_USER)

    async def close(self):
        await self.driver.close()

    async def init_db(self):
        async with self.driver.session() as s:
            await s.run("CREATE CONSTRAINT target_scan_id_unique IF NOT EXISTS FOR (t:Target) REQUIRE t.scan_id IS UNIQUE")
            await s.run("CREATE INDEX target_scan_id_index IF NOT EXISTS FOR (t:Target) ON (t.scan_id)")
            await s.run("CREATE INDEX finding_created_at_index IF NOT EXISTS FOR (f:Finding) ON (f.created_at)")

    async def create_target(self, url: str, scan_id: str) -> None:
        logger.debug("create_target: url=%s, scan_id=%s", url, scan_id)
        async with self.driver.session() as s:
            result = await s.run(
                """MERGE (t:Target {url: $url})
                SET t.scan_id = $scan_id, t.scanned_at = datetime()
                """, url=url, scan_id=scan_id)
            summary = await result.consume()
            logger.info("create_target summary: %s", summary.counters)

    async def add_port(self, target_url: str, port: int, service: str = "") -> None:
        logger.debug("add_port: target=%s, port=%d, service=%s", target_url, port, service)
        async with self.driver.session() as s:
            result = await s.run(
            """MATCH (t:Target {url: $url})
            MERGE (p:Port {number: $port})-[:BELONGS_TO]->(t)
            SET p.service = $service
            MERGE (t)-[:HAS_PORT]->(p)
            """, url=target_url, port=port, service=service)
            summary = await result.consume()
            logger.info("add_port summary: %s", summary.counters)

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
            summary = await result.consume()
            logger.info("add_finding summary: %s", summary.counters)
            if record is None:
                logger.error("add_finding: Target node not found for url=%s, or match failed", target_url)
                return ""
            return record.get("fid") or ""

    async def get_graph_data(self, scan_id: str) -> dict:
        """
        Return nodes and links for the given scan_id.

        Fix: Use explicit RETURN of elementId(startNode(r)) / elementId(endNode(r))
        so we don't rely on relationship.start_node / .end_node which are absent on
        Neo4j driver 5.x when the relationship is returned from an OPTIONAL MATCH.

        Fix: Run _serialize_props() on every node's property map to convert
        neo4j.time.DateTime (and friends) to ISO-8601 strings before returning,
        so FastAPI's JSON encoder never encounters unserializable types.
        """
        logger.debug("get_graph_data: scan_id=%s", scan_id)
        async with self.driver.session() as s:
            result = await s.run(
                """MATCH (t:Target {scan_id: $sid})
                OPTIONAL MATCH (t)-[r]-(n)
                RETURN
                    t,
                    n,
                    r,
                    elementId(t)         AS t_id,
                    elementId(n)         AS n_id,
                    elementId(r)         AS r_id,
                    elementId(startNode(r)) AS r_src,
                    elementId(endNode(r))   AS r_tgt,
                    type(r)              AS r_type
                """, sid=scan_id)

            nodes: list[dict] = []
            links: list[dict] = []
            seen_nodes: set[str] = set()
            seen_links: set[str] = set()

            async for record in result:
                t_node  = record["t"]
                n_node  = record["n"]
                t_id    = record["t_id"]
                n_id    = record["n_id"]
                r_id    = record["r_id"]
                r_src   = record["r_src"]
                r_tgt   = record["r_tgt"]
                r_type  = record["r_type"]

                # ── Target node ──────────────────────────────────────────
                if t_id and t_id not in seen_nodes:
                    seen_nodes.add(t_id)
                    nodes.append({
                        "id":    t_id,
                        "label": list(t_node.labels)[0],
                        "props": _serialize_props(dict(t_node)),
                    })

                # ── Related node ─────────────────────────────────────────
                if n_id and n_id not in seen_nodes:
                    seen_nodes.add(n_id)
                    nodes.append({
                        "id":    n_id,
                        "label": list(n_node.labels)[0],
                        "props": _serialize_props(dict(n_node)),
                    })

                # ── Relationship ─────────────────────────────────────────
                if r_id and r_src and r_tgt:
                    link_key = f"{r_id}"
                    if link_key not in seen_links:
                        seen_links.add(link_key)
                        links.append({
                            "source": r_src,
                            "target": r_tgt,
                            "type":   r_type,
                        })

            logger.debug(
                "get_graph_data: returning nodes=%d, links=%d for scan_id=%s",
                len(nodes), len(links), scan_id,
            )
            return {"nodes": nodes, "links": links}

    async def get_findings(self, scan_id: str) -> list[dict]:
        """
        Return all Finding nodes for the given scan_id, with their endpoint paths.
        Used by the /api/findings/{scan_id} route to replace mock data.
        """
        logger.debug("get_findings: scan_id=%s", scan_id)
        async with self.driver.session() as s:
            result = await s.run(
                """MATCH (t:Target {scan_id: $sid})-[:HAS_FINDING]->(f:Finding)
                OPTIONAL MATCH (e:Endpoint)-[:HAS_FINDING]->(f)
                RETURN
                    f.severity    AS severity,
                    f.vuln_type   AS vuln_type,
                    f.description AS description,
                    f.confirmed   AS confirmed,
                    f.created_at  AS created_at,
                    e.path        AS endpoint
                ORDER BY f.created_at DESC
                """, sid=scan_id)
            findings = []
            async for record in result:
                findings.append({
                    "endpoint":    record["endpoint"] or "/",
                    "severity":    record["severity"],
                    "vuln_type":   record["vuln_type"],
                    "description": record["description"],
                    "confirmed":   record["confirmed"],
                    "created_at":  record["created_at"].isoformat() if record["created_at"] else None,
                })
            logger.debug("get_findings: returning %d findings for scan_id=%s", len(findings), scan_id)
            return findings

    async def delete_scan(self, scan_id: str) -> None:
        async with self.driver.session() as s:
            await s.run("MATCH (t:Target {scan_id: $sid}) DETACH DELETE t", sid=scan_id)


neo4j_client = Neo4jClient()
