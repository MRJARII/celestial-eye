"""Passive web surface, form hygiene, and configuration audit module.

Performs strictly non-destructive, passive inspection of the fetched HTML page
and standard public metadata endpoints without sending attack payloads.
"""

import re
from html.parser import HTMLParser
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin, urlparse

import requests

from scanner.models import make_finding

ERROR_SIGNATURES = [
    ("SQL Syntax / Database Error Disclosure", re.compile(r"(you have an error in your sql syntax|warning:\s*mysql|sqlite3\.operationalerror|pg_query\(\)|ora-\d{5}|odbc sql server driver)", re.IGNORECASE)),
    ("Server Stack Trace / Debug Output", re.compile(r"(traceback \(most recent call last\)|werkzeug debugger|exception in thread|stack trace:|fatal error:.*on line \d+)", re.IGNORECASE)),
    ("Open Directory Listing Enabled", re.compile(r"<title>\s*Index of\s+/[^<]*</title>", re.IGNORECASE)),
]

CSRF_FIELD_HINTS = ("csrf", "_token", "xsrf", "authenticity_token", "__requestverificationtoken")


class _FormExtractor(HTMLParser):
    """Lightweight HTML parser extracting forms, inputs, and external HTTP links."""

    def __init__(self) -> None:
        super().__init__()
        self.forms: List[Dict[str, Any]] = []
        self._current_form: Optional[Dict[str, Any]] = None
        self.insecure_assets: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[tuple]) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        t = tag.lower()
        if t == "form":
            self._current_form = {
                "action": attr_map.get("action", ""),
                "method": attr_map.get("method", "GET").upper() or "GET",
                "inputs": [],
            }
        elif t == "input" and self._current_form is not None:
            self._current_form["inputs"].append(
                {
                    "name": attr_map.get("name", ""),
                    "type": attr_map.get("type", "text").lower(),
                    "autocomplete": attr_map.get("autocomplete", "").lower(),
                }
            )
        elif t in {"script", "img", "iframe", "link"}:
            ref = attr_map.get("src") or attr_map.get("href") or ""
            if ref.lower().startswith("http://"):
                self.insecure_assets.append(ref)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form" and self._current_form is not None:
            self.forms.append(self._current_form)
            self._current_form = None


def analyze_surface(
    target_url: str,
    html_body: str,
    check_standard_files: bool = True,
) -> Dict[str, Any]:
    """Audit passive HTML forms, mixed content, exposed errors, and public metadata."""
    findings: List[Dict[str, Any]] = []
    parsed_target = urlparse(target_url)
    parser = _FormExtractor()
    try:
        parser.feed(html_body or "")
    except Exception:
        pass

    # 1. Passive error/directory-listing signatures in response body
    for title, pattern in ERROR_SIGNATURES:
        match = pattern.search(html_body or "")
        if match:
            findings.append(
                make_finding(
                    title=title,
                    category="Security Misconfiguration",
                    owasp="A05:2021 - Security Misconfiguration",
                    severity="Medium",
                    affected_url=target_url,
                    description=(
                        "The HTTP response body contains verbose error details or directory "
                        "listing output that can reveal internal application paths or database structure."
                    ),
                    evidence=match.group(0)[:140],
                    remediation="Disable debug tracebacks/directory listings in production and show generic error pages.",
                    module="Surface Auditor",
                )
            )

    # 2. Mixed content on HTTPS pages
    if parsed_target.scheme.lower() == "https" and parser.insecure_assets:
        sample = ", ".join(parser.insecure_assets[:3])
        findings.append(
            make_finding(
                title="Mixed Content: Insecure HTTP Subresources on HTTPS Page",
                category="Transport & Mixed Content",
                owasp="A02:2021 - Cryptographic Failures",
                severity="Medium",
                affected_url=target_url,
                description="An HTTPS page references subresources over unencrypted HTTP.",
                evidence=f"Sample resource(s): {sample}",
                remediation="Load all scripts, stylesheets, and media assets over HTTPS.",
                module="Surface Auditor",
            )
        )

    # 3. Form security hygiene checks
    for idx, form in enumerate(parser.forms, start=1):
        action = form["action"] or target_url
        resolved_action = urljoin(target_url, action)
        method = form["method"]
        inputs = form["inputs"]
        input_names = [i["name"].lower() for i in inputs if i["name"]]
        has_password = any(i["type"] == "password" for i in inputs)

        if urlparse(resolved_action).scheme.lower() == "http" and (
            has_password or parsed_target.scheme.lower() == "https"
        ):
            findings.append(
                make_finding(
                    title=f"Form #{idx} Submits Data Over Insecure HTTP",
                    category="Form & Input Hygiene",
                    owasp="A02:2021 - Cryptographic Failures",
                    severity="High" if has_password else "Medium",
                    affected_url=resolved_action,
                    description="An HTML form targets an unencrypted http:// action endpoint.",
                    evidence=f"<form method='{method}' action='{resolved_action}'>",
                    remediation="Update the form action to an HTTPS endpoint.",
                    module="Surface Auditor",
                )
            )

        if has_password and method == "GET":
            findings.append(
                make_finding(
                    title=f"Password Form #{idx} Uses HTTP GET Method",
                    category="Form & Input Hygiene",
                    owasp="A07:2021 - Identification and Authentication Failures",
                    severity="High",
                    affected_url=resolved_action,
                    description="Submitting credentials via GET exposes passwords in URLs, browser history, and server logs.",
                    evidence=f"<form method='GET' action='{resolved_action}'>",
                    remediation="Change the form method to POST over HTTPS.",
                    module="Surface Auditor",
                )
            )

        if method == "POST" and not any(
            any(hint in name for hint in CSRF_FIELD_HINTS) for name in input_names
        ):
            findings.append(
                make_finding(
                    title=f"POST Form #{idx} Missing Visible Anti-CSRF Token Field",
                    category="Form & Input Hygiene",
                    owasp="A01:2021 - Broken Access Control",
                    severity="Medium",
                    affected_url=resolved_action,
                    description=(
                        "No common anti-CSRF hidden token field was detected in this POST form. "
                        "Verify CSRF protection via Synchronizer Token or SameSite cookies."
                    ),
                    evidence=f"Form inputs: {', '.join(input_names) or 'none'}",
                    remediation="Include a cryptographically random anti-CSRF token in state-changing POST forms.",
                    module="Surface Auditor",
                )
            )

    # 4. Standard public security metadata checks (non-intrusive)
    public_files: Dict[str, Any] = {}
    if check_standard_files:
        base_root = f"{parsed_target.scheme}://{parsed_target.netloc}"
        for path in ("/robots.txt", "/.well-known/security.txt"):
            full_url = urljoin(base_root, path)
            try:
                r = requests.get(
                    full_url,
                    timeout=5,
                    allow_redirects=False,
                    headers={"User-Agent": "CelestialEye-Scanner/1.0"},
                )
                public_files[path] = {"status": r.status_code, "url": full_url}
                if path == "/.well-known/security.txt" and r.status_code != 200:
                    findings.append(
                        make_finding(
                            title="Missing /.well-known/security.txt Contact Policy",
                            category="Security Posture",
                            owasp="A05:2021 - Security Misconfiguration",
                            severity="Info",
                            affected_url=full_url,
                            description="Publishing a security.txt file helps security researchers report vulnerabilities responsibly.",
                            evidence=f"HTTP {r.status_code} at {full_url}",
                            remediation="Publish a RFC 9116 compliant /.well-known/security.txt file.",
                            module="Surface Auditor",
                        )
                    )
            except requests.RequestException:
                public_files[path] = {"status": "unreachable", "url": full_url}

    return {
        "forms_found": len(parser.forms),
        "public_files": public_files,
        "findings": findings,
    }
