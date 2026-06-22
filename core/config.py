from pydantic_settings import BaseSettings
import os
import dotenv

dotenv.load_dotenv()


class Settings(BaseSettings):
    ANTHROPIC_API_KEY: str = ""
    GROQ_API_KEY: str = ""
    GROQ_MODEL: str = "llama-3.3-70b-versatile"
    OPENROUTER_API_KEY: str = ""
    OPENROUTER_MODEL: str = "deepseek/deepseek-chat-v3"

    LLM_PROVIDER: str = "openrouter"
    LLM_MODEL: str = "deepseek/deepseek-chat-v3"

    NEO4J_URI: str = "bolt://localhost:7687"
    NEO4J_USER: str = "neo4j"
    NEO4J_PASSWORD: str = "changeme123"

    MCP_HTTPX_URL: str = "http://localhost:8100/sse"
    MCP_NAABU_URL: str = "http://localhost:8101/sse"
    MCP_SQLI_URL: str = "http://localhost:8102/sse"
    MCP_NUCLEI_URL: str = "http://localhost:8103/sse"
    MCP_KATANA_URL: str = "http://localhost:8104/sse"

    LOCALHOST_ONLY: bool = True
    JWT_SECRET: str = "change-me-in-production"
    JWT_EXPIRE_MINUTES: int = 60
    VERIFY_SSL: bool = True

    SMTP_HOST: str = ""
    SMTP_USER: str = ""
    SMTP_PASS: str = ""
    ALERT_EMAIL: str = ""
    SLACK_WEBHOOK: str = ""

    GOOGLE_SHEET_ID: str = ""
    JIRA_URL: str = ""
    JIRA_TOKEN: str = ""
    JIRA_PROJECT: str = ""

    model_config = {"env_file": ".env", "extra": "ignore"}


settings = Settings()
