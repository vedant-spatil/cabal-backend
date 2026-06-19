import asyncio
import logging
from orchestrator.state import SwarmState

logger = logging.getLogger(__name__)


async def report_node(state: SwarmState) -> SwarmState:
    """Simulate final report generation from accumulated findings."""
    logger.info("report_node: ENTER")

    # Simulate report-building work
    await asyncio.sleep(1.0)

    findings = state.get("findings", [])
    summary = {
        "total_findings": len(findings),
        "critical": sum(1 for f in findings if f.get("severity") == "critical"),
        "high": sum(1 for f in findings if f.get("severity") == "high"),
        "medium": sum(1 for f in findings if f.get("severity") == "medium"),
        "low": sum(1 for f in findings if f.get("severity") == "low"),
        "info": sum(1 for f in findings if f.get("severity") == "info"),
    }
    logger.debug("report_node: summary stats=%s", summary)

    state["findings"].append({
        "phase": "report",
        "type": "report_summary",
        "detail": summary,
    })

    state["phase"] = "report_done"
    logger.info("report_node: EXIT — report generated with %d total findings", len(findings))
    return state
