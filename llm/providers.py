from __future__ import annotations
import logging
from typing import Any
from core.config import settings

logger = logging.getLogger(__name__)

def get_llm(provider: str | None = None, model: str | None = None,) -> Any:
    """
    Return a LangChain chat model for the requested provider.

    Falls back to settings.LLM_PROVIDER / settings.LLM_MODEL when
    provider / model are not explicitly passed.
    """
    p = (provider or settings.LLM_PROVIDER).lower().strip()
    m = model or settings.LLM_MODEL
    logger.info("get_llm: provider=%s, model=%s", p, m)

    if p == "anthropic":
        from langchain_anthropic import ChatAnthropic

        if not settings.ANTHROPIC_API_KEY:
            raise ValueError("ANTHROPIC_API_KEY is not set in .env")
        return ChatAnthropic(
            model=m or "claude-sonnet-4-5",
            api_key=settings.ANTHROPIC_API_KEY,
        )

    elif p == "groq":
        try:
            from langchain_groq import ChatGroq
        except ImportError as exc:
            raise ImportError(
                "langchain-groq is not installed. Run: pip install langchain-groq"
            ) from exc

        if not settings.GROQ_API_KEY:
            raise ValueError("GROQ_API_KEY is not set in .env")
        return ChatGroq(
            model=m or "llama3-8b-8192",
            api_key=settings.GROQ_API_KEY,
        )

    elif p == "openrouter":
        try:
            from langchain_openai import ChatOpenAI
        except ImportError as exc:
            raise ImportError(
                "langchain-openai is not installed. Run: pip install langchain-openai"
            ) from exc

        if not settings.OPENROUTER_API_KEY:
            raise ValueError("OPENROUTER_API_KEY is not set in .env")
        return ChatOpenAI(
            model=m or "openai/gpt-4o",
            api_key=settings.OPENROUTER_API_KEY,
            base_url="https://openrouter.ai/api/v1",
            default_headers={
                "HTTP-Referer": "https://cabal.local",
                "X-Title": "Cabal Security Scanner",
            },
        )

    else:
        raise ValueError(
            f"Unknown LLM provider '{p}'. "
            "Choose one of: anthropic, groq, openrouter"
        )
