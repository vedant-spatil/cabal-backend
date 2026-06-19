from __future__ import annotations
from typing import Any, Dict


class BaseAgent:
    """Base class for all Cabal security-scanning agents."""

    name: str = "base_agent"

    def __init__(self, name: str | None = None) -> None:
        if name is not None:
            self.name = name

    async def run(self, state: Dict[str, Any]) -> Dict[str, Any]:
        """Execute the agent's logic on the given state.

        Subclasses must override this method.
        """
        raise NotImplementedError(
            f"{self.__class__.__name__}.run() is not implemented"
        )
