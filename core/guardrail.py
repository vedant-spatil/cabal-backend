import logging
from urllib.parse import urlparse

logger = logging.getLogger(__name__)


class Guardrail:
    """Ensures scan tools only operate within the approved target domain."""

    def __init__(self):
        self._scopes: dict[str, str] = {}

    def register_scope(self, scan_id: str, domain: str):
        """Store the approved domain for a scan."""
        # Normalise: strip protocol if accidentally passed
        parsed = urlparse(domain)
        clean_domain = parsed.hostname or parsed.path.strip("/")
        self._scopes[scan_id] = clean_domain.lower()
        logger.info("register_scope: scan_id=%s, approved_domain=%s", scan_id, clean_domain.lower())

    def check_scope(self, scan_id: str, url: str):
        """Verify the URL belongs to the approved domain for this scan.

        Raises ValueError if the URL is out of scope.
        """
        logger.debug("check_scope: scan_id=%s, url=%s", scan_id, url)
        approved = self._scopes.get(scan_id)
        if approved is None:
            raise ValueError(
                f"No scope registered for scan {scan_id}. "
                "Call register_scope() first."
            )
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        if host != approved and not host.endswith(f".{approved}"):
            logger.warning("check_scope: OUT OF SCOPE — host=%s, approved=%s", host, approved)
            raise ValueError(
                f"URL '{url}' (host={host}) is out of scope. "
                f"Approved domain: {approved}"
            )

    def get_scope(self, scan_id: str) -> str | None:
        return self._scopes.get(scan_id)


guardrail = Guardrail()
