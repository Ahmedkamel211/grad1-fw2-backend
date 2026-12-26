"""Offline unit and API smoke tests for the FW2 recon automation backend."""

import unittest

import httpx
from pydantic import ValidationError

from app.core.config import Settings
from app.core.guardrails import TargetNotAllowedError, validate_target_url
from app.main import app
from app.tools.crawler_parser import parse_html_document
from app.tools.nmap_wrapper import parse_nmap_xml
from app.tools.zap_wrapper import normalize_zap_alerts


class TestGuardrailsAndConfig(unittest.TestCase):
    """Verify allowlist scoping and loopback-only server configuration."""

    def test_allowed_lab_targets(self) -> None:
        self.assertEqual(
            validate_target_url("http://127.0.0.1:8080"),
            "http://127.0.0.1:8080/",
        )
        self.assertEqual(
            validate_target_url("http://127.0.0.1:3000/rest/products?q=test#top"),
            "http://127.0.0.1:3000/rest/products?q=test",
        )

    def test_blocked_targets(self) -> None:
        bad_urls = [
            "https://example.com",
            "http://127.0.0.1:9999",
            "http://127.0.0.1:8080@evil.com",
            "http://127.0.0.1.evil.com:8080",
            "file:///etc/passwd",
        ]
        for url in bad_urls:
            with self.subTest(url=url):
                with self.assertRaises(TargetNotAllowedError):
                    validate_target_url(url)

    def test_rejects_non_loopback_bind_host(self) -> None:
        with self.assertRaises(ValidationError):
            Settings(api_host="0.0.0.0")


class TestParsers(unittest.TestCase):
    """Verify HTML, Nmap XML, and ZAP alert normalizers offline."""

    def test_crawler_parser_same_origin_only(self) -> None:
        html = (
            "<html><head><title>Test</title></head><body>"
            '<a href="/page?id=1">In Scope</a>'
            '<a href="https://example.com/out">Out of Scope</a>'
            '<form action="/submit" method="post"><input name="item" type="text"></form>'
            "</body></html>"
        )
        parsed = parse_html_document(
            "http://127.0.0.1:8080/",
            html,
            {"Server": "Apache/2.4"},
        )
        self.assertEqual(parsed["links"], ["http://127.0.0.1:8080/page?id=1"])
        self.assertEqual(len(parsed["forms"]), 1)
        self.assertEqual(parsed["forms"][0]["method"], "POST")
        self.assertIn("server: Apache/2.4", parsed["tech_hints"])

    def test_nmap_xml_parser(self) -> None:
        xml_sample = (
            '<?xml version="1.0"?>'
            '<nmaprun args="nmap -sT -sV -p 8080 127.0.0.1">'
            '<host><status state="up"/>'
            '<address addr="127.0.0.1" addrtype="ipv4"/>'
            '<ports><port protocol="tcp" portid="8080">'
            '<state state="open"/>'
            '<service name="http" product="Apache httpd" version="2.4.25">'
            "<cpe>cpe:/a:apache:http_server:2.4.25</cpe>"
            "</service></port></ports></host></nmaprun>"
        )
        parsed = parse_nmap_xml(xml_sample)
        self.assertEqual(len(parsed["open_ports"]), 1)
        self.assertEqual(parsed["open_ports"][0]["port"], 8080)
        self.assertEqual(parsed["open_ports"][0]["product"], "Apache httpd")

    def test_zap_alert_normalizer(self) -> None:
        alerts = normalize_zap_alerts(
            [
                {
                    "pluginId": "10020",
                    "alert": "Missing Anti-clickjacking Header",
                    "risk": "Medium",
                    "confidence": "Medium",
                    "url": "http://127.0.0.1:8080/login.php",
                    "method": "GET",
                    "cweid": "1021",
                }
            ]
        )
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "medium")
        self.assertEqual(alerts[0]["cwe_id"], 1021)


class TestApiSmoke(unittest.IsolatedAsyncioTestCase):
    """Verify key HTTP routes without launching external scans."""

    async def test_health_and_allowlist_rejection(self) -> None:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            health = await client.get("/health")
            self.assertEqual(health.status_code, 200)
            self.assertEqual(health.json()["api_host"], "127.0.0.1")

            blocked = await client.post(
                "/api/v1/scans",
                json={"target_url": "https://example.com"},
            )
            self.assertEqual(blocked.status_code, 403)

            missing = await client.get("/api/v1/scans/nonexistent-id")
            self.assertEqual(missing.status_code, 404)


if __name__ == "__main__":
    unittest.main()
