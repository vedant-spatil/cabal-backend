import asyncio
import uuid
import logging
from orchestrator.state import SwarmState

logger = logging.getLogger(__name__)


async def auth_node(state: SwarmState) -> SwarmState:
    """Simulate authentication / credential testing on the target."""

    target = state["target_url"]
    logger.info("auth_node: ENTER — target=%s", target)

    # Simulate work
    await asyncio.sleep(1.0)

    state["findings"].extend([
        {
            "id": str(uuid.uuid4()),
            "phase": "auth",
            "type": "weak_credentials",
            "detail": f"Default credentials admin:admin accepted on {target}/admin",
            "severity": "critical",
        },
        {
            "id": str(uuid.uuid4()),
            "phase": "auth",
            "type": "weak_credentials",
            "detail": f"Basic auth endpoint {target}/api lacks rate-limiting",
            "severity": "high",
        },
        {
            "id": str(uuid.uuid4()),
            "phase": "auth",
            "type": "session_issue",
            "detail": "Session cookie missing Secure and HttpOnly flags",
            "severity": "medium",
        },
    ])
    logger.debug("auth_node: added 3 findings")

    state["phase"] = "auth_done"
    logger.info("auth_node: EXIT — total findings=%d", len(state.get('findings', [])))
    return state
