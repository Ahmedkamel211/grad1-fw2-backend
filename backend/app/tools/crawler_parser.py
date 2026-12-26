"""Pure HTML and header parsing helpers for the web endpoint inventory crawler."""

from typing import Any
from urllib.parse import parse_qs, urljoin, urlsplit, urlunsplit

from bs4 import BeautifulSoup

from app.core.guardrails import is_same_origin


def normalize_discovered_url(base_url: str, raw_ref: str) -> str | None:
    """Resolve a relative reference and keep it only if same-origin http/https."""
    if not raw_ref:
        return None
    cleaned = raw_ref.strip()
    if cleaned.startswith(("#", "javascript:", "mailto:", "tel:", "data:")):
        return None

    absolute = urljoin(base_url, cleaned)
    if not is_same_origin(base_url, absolute):
        return None

    parsed = urlsplit(absolute)
    path = parsed.path or "/"
    return urlunsplit((parsed.scheme.lower(), parsed.netloc.lower(), path, parsed.query, ""))


def extract_query_params(url: str) -> list[str]:
    """Return sorted unique query parameter names present in a URL."""
    parsed = urlsplit(url)
    return sorted(parse_qs(parsed.query, keep_blank_values=True).keys())


def extract_tech_hints(headers: dict[str, str], soup: BeautifulSoup) -> list[str]:
    """Collect basic framework/server hints from response headers and HTML meta tags."""
    hints: list[str] = []
    lower_headers = {k.lower(): v for k, v in headers.items()}

    for key in ("server", "x-powered-by", "x-aspnet-version", "x-generator"):
        value = lower_headers.get(key)
        if value:
            hints.append(f"{key}: {value}")

    for meta in soup.find_all("meta", attrs={"name": True, "content": True}):
        name = str(meta.get("name", "")).strip().lower()
        if name == "generator":
            content = str(meta.get("content", "")).strip()
            if content:
                hints.append(f"meta-generator: {content}")

    return sorted(set(hints))


def extract_forms(page_url: str, soup: BeautifulSoup) -> list[dict[str, Any]]:
    """Extract form action URLs, HTTP methods, and input field metadata."""
    forms: list[dict[str, Any]] = []
    for form in soup.find_all("form"):
        raw_action = str(form.get("action") or "").strip()
        action_url = normalize_discovered_url(page_url, raw_action) if raw_action else page_url
        if action_url is None:
            # Skip forms pointing to external origins.
            continue

        method = str(form.get("method") or "GET").strip().upper()
        fields: list[dict[str, str]] = []
        for field in form.find_all(["input", "select", "textarea"]):
            name = str(field.get("name") or "").strip()
            if not name:
                continue
            field_type = (
                field.name.lower()
                if field.name.lower() != "input"
                else str(field.get("type") or "text").strip().lower()
            )
            fields.append({"name": name, "type": field_type})

        forms.append(
            {
                "page_url": page_url,
                "action": action_url,
                "method": method,
                "fields": fields,
            }
        )
    return forms


def parse_html_document(
    page_url: str,
    html: str,
    headers: dict[str, str],
) -> dict[str, Any]:
    """Parse an HTML page into normalized links, forms, params, and tech hints."""
    soup = BeautifulSoup(html, "lxml")

    links: set[str] = set()
    assets: set[str] = set()

    for anchor in soup.find_all("a", href=True):
        normalized = normalize_discovered_url(page_url, str(anchor["href"]))
        if normalized:
            links.add(normalized)

    for tag, attr in (("script", "src"), ("link", "href")):
        for elem in soup.find_all(tag, attrs={attr: True}):
            normalized = normalize_discovered_url(page_url, str(elem[attr]))
            if normalized:
                assets.add(normalized)

    forms = extract_forms(page_url, soup)
    tech_hints = extract_tech_hints(headers, soup)
    title = soup.title.string.strip() if soup.title and soup.title.string else None

    return {
        "title": title,
        "links": sorted(links),
        "assets": sorted(assets),
        "query_params": extract_query_params(page_url),
        "forms": forms,
        "tech_hints": tech_hints,
    }
