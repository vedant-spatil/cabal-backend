import asyncio
import uuid
import logging
from orchestrator.state import SwarmState

logger = logging.getLogger(__name__)


async def vuln_node(state: SwarmState) -> SwarmState:
    """Simulate vulnerability scanning (SQLi, XSS) on the target."""

    target = state["target_url"]
    logger.info("vuln_node: ENTER — target=%s", target)

    # Simulate work
    await asyncio.sleep(1.5)

    state["findings"].extend([
        {
            "id": str(uuid.uuid4()),
            "phase": "vuln",
            "type": "sqli",
            "detail": (
                f"SQL injection found on {target}/search?q= — "
                "parameter 'q' is vulnerable to UNION-based injection"
            ),
            "severity": "critical",
        },
        {
            "id": str(uuid.uuid4()),
            "phase": "vuln",
            "type": "sqli",
            "detail": (
                f"Blind SQL injection detected on {target}/api/users?id= — "
                "boolean-based blind via parameter 'id'"
            ),
            "severity": "high",
        },
        {
            "id": str(uuid.uuid4()),
            "phase": "vuln",
            "type": "xss",
            "detail": (
                f"Reflected XSS on {target}/comment?text= — "
                "unescaped output in HTML body via parameter 'text'"
            ),
            "severity": "high",
        },
        {
            "id": str(uuid.uuid4()),
            "phase": "vuln",
            "type": "xss",
            "detail": (
                f"Stored XSS in {target}/profile/bio — "
                "JavaScript executes on profile view"
            ),
            "severity": "critical",
        },
    ])
    logger.debug("vuln_node: added 4 findings")

    state["phase"] = "vuln_done"
    logger.info("vuln_node: EXIT — total findings=%d", len(state.get('findings', [])))
    return state
