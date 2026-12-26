"""Target scope allowlist and URL normalization guardrails."""

from urllib.parse import urlsplit, urlunsplit

from app.core.config import get_settings


class TargetNotAllowedError(ValueError):
    """Raised when a target URL falls outside the configured lab allowlist."""


def _origin_tuple(url: str) -> tuple[str, str, int]:
    """Parse a URL into a strict (scheme, hostname, port) origin tuple."""
    if not url or any(ch.isspace() for ch in url):
        raise TargetNotAllowedError(f"Invalid target URL: {url!r}")

    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise TargetNotAllowedError(
            f"Unsupported scheme {scheme!r}; only http/https are allowed."
        )

    if parsed.username is not None or parsed.password is not None:
        raise TargetNotAllowedError(
            "URLs with embedded credentials are not allowed."
        )

    hostname = (parsed.hostname or "").lower()
    if not hostname:
        raise TargetNotAllowedError(f"Target URL is missing a hostname: {url!r}")

    try:
        port = parsed.port
    except ValueError as exc:
        raise TargetNotAllowedError(f"Invalid port in URL: {url!r}") from exc

    if port is None:
        port = 443 if scheme == "https" else 80

    return (scheme, hostname, port)


def validate_target_url(url: str, allowed_targets: list[str] | None = None) -> str:
    """Validate URL against the strict lab allowlist and return normalized URL.

    Preserves path and query (drops fragments) so callers can pass either a
    root target URL or a specific in-scope path on DVWA / Juice Shop.
    """
    targets = (
        allowed_targets
        if allowed_targets is not None
        else get_settings().allowed_targets
    )
    allowed_origins = {_origin_tuple(item) for item in targets}

    candidate_origin = _origin_tuple(url.strip())
    if candidate_origin not in allowed_origins:
        raise TargetNotAllowedError(
            f"Target {url!r} is outside the lab allowlist: {targets}"
        )

    parsed = urlsplit(url.strip())
    scheme, hostname, port = candidate_origin
    default_port = 443 if scheme == "https" else 80
    netloc = hostname if port == default_port else f"{hostname}:{port}"
    path = parsed.path or "/"
    return urlunsplit((scheme, netloc, path, parsed.query, ""))


def extract_target_parts(url: str) -> tuple[str, str, int]:
    """Return validated (scheme, hostname, port) for tools like Nmap."""
    normalized = validate_target_url(url)
    return _origin_tuple(normalized)


def is_same_origin(base_url: str, candidate_url: str) -> bool:
    """Return True if candidate_url shares exact scheme, host, and port."""
    try:
        return _origin_tuple(base_url) == _origin_tuple(candidate_url)
    except TargetNotAllowedError:
        return False
