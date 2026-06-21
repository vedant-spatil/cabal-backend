import logging
from langgraph.graph import StateGraph, END
from agents.recon_agent import recon_node
from agents.vuln_agent import vuln_node
from agents.auth_agent import auth_node
from agents.report_agent import report_node
from agents.persist_agent import persist_node
from orchestrator.state import SwarmState

logger = logging.getLogger(__name__)

def build_graph():
    logger.info("build_graph() called — constructing state graph")
    g = StateGraph(SwarmState)
    g.add_node("recon", recon_node)
    g.add_node("vuln", vuln_node)
    g.add_node("auth", auth_node)
    g.add_node("report", report_node)
    g.add_node("persist", persist_node)
    g.set_entry_point("recon")

    def route_after_recon(state: SwarmState):
        logger.debug("route_after_recon: routing to 'vuln'")
        return "vuln"

    def route_after_vuln(state: SwarmState):
        destination = "auth" if state.get("findings") else "report"
        logger.debug("route_after_vuln: findings=%d, routing to '%s'", len(state.get('findings', [])), destination)
        return destination

    g.add_conditional_edges("recon", route_after_recon, {"vuln": "vuln"})
    g.add_conditional_edges("vuln", route_after_vuln, {"auth": "auth", "report": "report"})
    g.add_edge("auth", "report")
    g.add_edge("report", "persist")   # persist after report, before END
    g.add_edge("persist", END)

    compiled = g.compile()
    logger.info("build_graph() complete — pipeline: recon→vuln→auth→report→persist→END")
    return compiled