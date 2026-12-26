"""Automated tests for Celestial Eye analyzer modules and Flask API."""

import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scanner.cookie_analyzer import analyze_cookies
from scanner.header_analyzer import analyze_headers
from scanner.report_generator import generate_html_report
from scanner.surface_analyzer import analyze_surface
from scanner.url_analyzer import analyze_url, normalize_url


def test_normalize_url_adds_scheme_and_validates():
    assert normalize_url("example.com/login") == "https://example.com/login"
    assert normalize_url("localhost:5000/demo") == "http://localhost:5000/demo"
    with pytest.raises(ValueError):
        normalize_url("")
    with pytest.raises(ValueError):
        normalize_url("ftp://example.com")


def test_url_analyzer_flags_suspicious_indicators():
    url = "http://login.secure.account.example.com/files/../../etc/passwd?redirect=https://evil.test&q=%3Cscript%3E"
    res = analyze_url(url)
    titles = {f["title"] for f in res["findings"]}

    assert res["anatomy"]["protocol"] == "http"
    assert res["anatomy"]["domain"] == "login.secure.account.example.com"
    assert "Insecure Transport Protocol (HTTP)" in titles
    assert "Deeply Nested Subdomain Structure" in titles
    assert "Path Traversal Sequence Detected in URL" in titles
    assert "Suspicious Percent-Encoded Characters in URL" in titles
    assert "Potential Open Redirect Parameter Pattern" in titles


def test_header_analyzer_flags_missing_weak_cors_and_disclosure():
    prefetched = {
        "engine": "test-mock",
        "status_code": 200,
        "final_url": "https://demo.local/",
        "headers": {
            "content-security-policy": "default-src * 'unsafe-inline'",
            "access-control-allow-origin": "*",
            "server": "Apache/2.4.54",
        },
        "set_cookies": [],
    }
    res = analyze_headers("https://demo.local/", prefetched=prefetched, prefer_java=False)
    titles = {f["title"] for f in res["findings"]}

    assert "Permissive Content-Security-Policy (CSP) Configuration" in titles
    assert "Overly Permissive CORS Policy (Wildcard Origin)" in titles
    assert "Information Disclosure via 'server' Header" in titles
    assert "Missing Security Header: Strict-Transport-Security (HSTS)" in titles
    assert "Missing Security Header: X-Frame-Options" in titles


def test_cookie_analyzer_detects_missing_flags():
    res = analyze_cookies(
        [
            "sessionid=abc123; Path=/",
            "secure_pref=1; Path=/; Secure; HttpOnly; SameSite=Strict",
        ],
        "https://demo.local/",
    )
    assert len(res["cookies"]) == 2
    assert len(res["findings"]) == 1
    assert "sessionid" in res["findings"][0]["title"]


def test_surface_analyzer_checks_forms_and_mixed_content():
    html = """
    <html><body>
      <script src="http://cdn.insecure.local/app.js"></script>
      <form method="POST" action="http://demo.local/login">
        <input type="text" name="user">
        <input type="password" name="pass">
      </form>
    </body></html>
    """
    res = analyze_surface(
        "https://demo.local/login", html, check_standard_files=False
    )
    titles = {f["title"] for f in res["findings"]}
    assert res["forms_found"] == 1
    assert "Mixed Content: Insecure HTTP Subresources on HTTPS Page" in titles
    assert "Form #1 Submits Data Over Insecure HTTP" in titles
    assert "POST Form #1 Missing Visible Anti-CSRF Token Field" in titles


def test_report_generator_escapes_html_and_renders_summary():
    html = generate_html_report(
        {
            "scan_id": "abc123",
            "target_url": "https://demo.local/?x=<script>",
            "started_at": "2026-04-08 10:00:00 UTC",
            "completed_at": "2026-04-08 10:00:02 UTC",
            "header_engine": "python-requests-fallback",
            "summary": {"Critical": 0, "High": 1, "Medium": 0, "Low": 0, "Info": 0, "security_score": 85},
            "findings": [
                {
                    "title": "Test <Finding>",
                    "category": "Headers",
                    "owasp": "A05:2021",
                    "severity": "High",
                    "affected_url": "https://demo.local/",
                    "description": "Missing CSP",
                    "evidence": "<script>alert(1)</script>",
                    "remediation": "Add CSP",
                    "module": "Header Analyzer",
                }
            ],
            "url_anatomy": {"protocol": "https", "domain": "demo.local", "port": 443, "path": "/", "query_params": []},
            "header_matrix": [{"header": "CSP", "status": "Missing", "value": "—"}],
            "cookies": [],
            "tls_summary": {"enabled": True, "protocol": "TLSv1.3", "subject": "CN=demo.local", "issuer": "CA", "expires_at": "2027-01-01"},
        }
    )
    assert "Celestial Eye" in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "<script>alert(1)</script>" not in html


def test_flask_api_end_to_end_against_local_http_server():
    from app import app, scan_manager

    class DemoHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("X-Powered-By", "UnitTest/1.0")
            self.send_header("Set-Cookie", "sid=xyz; Path=/")
            self.end_headers()
            self.wfile.write(
                b"<html><body><form method='POST' action='/submit'><input name='u'></form></body></html>"
            )

        def log_message(self, format, *args):
            return

    server = HTTPServer(("127.0.0.1", 0), DemoHandler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()

    try:
        client = app.test_client()

        # Dashboard renders
        home = client.get("/")
        assert home.status_code == 200
        assert b"Celestial Eye" in home.data

        # Requires authorization confirmation
        denied = client.post("/api/scan/start", json={"target_url": f"http://127.0.0.1:{port}", "authorized": False})
        assert denied.status_code == 400

        # Run synchronous scan through ScanManager and inspect API endpoints
        session = scan_manager.start_scan(f"http://127.0.0.1:{port}/", run_async=False)
        scan_id = session["scan_id"]
        assert session["status"] == "completed"
        assert session["summary"]["total"] >= 3

        status_resp = client.get(f"/api/scan/{scan_id}/status")
        assert status_resp.status_code == 200
        assert status_resp.get_json()["scan_id"] == scan_id

        report_resp = client.get(f"/api/scan/{scan_id}/report")
        assert report_resp.status_code == 200
        assert "attachment;" in report_resp.headers.get("Content-Disposition", "")
        assert b"Celestial Eye" in report_resp.data
    finally:
        server.shutdown()
        server.server_close()
