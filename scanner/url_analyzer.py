"""URL validation, anatomy parsing, and suspicious URL pattern analyzer."""

import ipaddress
import re
from typing import Any, Dict, List, Tuple
from urllib.parse import parse_qs, unquote, urlparse

from scanner.models import make_finding

OPEN_REDIRECT_PARAMS = {
    "url",
    "redirect",
    "redirect_url",
    "redirect_uri",
    "next",
    "return",
    "return_url",
    "returnto",
    "goto",
    "dest",
    "destination",
    "continue",
}

SUSPICIOUS_PARAM_PATTERNS: List[Tuple[str, re.Pattern[str], str]] = [
    (
        "Script / HTML Markup in URL Parameter",
        re.compile(r"<\s*script|javascript:|onerror\s*=|onload\s*=", re.IGNORECASE),
        "A03:2021 - Injection (XSS Hygiene)",
    ),
    (
        "SQL Pattern Indicator in URL Parameter",
        re.compile(
            r"(\bunion\s+select\b|\bor\s+1\s*=\s*1\b|'\s*or\s*'|--\s*$)",
            re.IGNORECASE,
        ),
        "A03:2021 - Injection (SQLi Hygiene)",
    ),
]


def normalize_url(raw_url: str) -> str:
    """Validate and normalize a target URL, defaulting missing scheme to HTTPS."""
    candidate = (raw_url or "").strip()
    if not candidate:
        raise ValueError("Target URL cannot be empty.")

    if "://" not in candidate:
        # Local development hosts commonly serve HTTP by default.
        lowered = candidate.lower()
        scheme = (
            "http"
            if lowered.startswith(("localhost", "127.0.0.1", "[::1]"))
            else "https"
        )
        candidate = f"{scheme}://{candidate}"

    parsed = urlparse(candidate)
    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError("Only HTTP and HTTPS target URLs are supported.")
    if not parsed.netloc or not parsed.hostname:
        raise ValueError("Invalid URL: missing valid hostname.")

    return candidate


def parse_url_anatomy(url: str) -> Dict[str, Any]:
    """Decompose a URL into protocol, domain, port, path, query params, and fragment."""
    parsed = urlparse(url)
    default_port = 443 if parsed.scheme.lower() == "https" else 80
    query_dict = parse_qs(parsed.query, keep_blank_values=True)

    return {
        "normalized_url": url,
        "protocol": parsed.scheme.lower(),
        "domain": parsed.hostname or "",
        "port": parsed.port or default_port,
        "explicit_port": parsed.port is not None,
        "path": parsed.path or "/",
        "query_params": [
            {"key": k, "values": v} for k, v in query_dict.items()
        ],
        "fragment": parsed.fragment or "",
        "length": len(url),
    }


def _is_ip_host(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def analyze_url(url: str) -> Dict[str, Any]:
    """Analyze URL structure and detect suspicious or insecure URL indicators."""
    anatomy = parse_url_anatomy(url)
    findings: List[Dict[str, Any]] = []
    parsed = urlparse(url)
    hostname = anatomy["domain"]
    decoded_url = unquote(url)

    # 1. Insecure HTTP protocol
    if anatomy["protocol"] == "http":
        is_local = hostname in {"localhost", "127.0.0.1", "::1"}
        findings.append(
            make_finding(
                title="Insecure Transport Protocol (HTTP)",
                category="URL & Transport Security",
                owasp="A02:2021 - Cryptographic Failures",
                severity="Low" if is_local else "High",
                affected_url=url,
                description=(
                    "The target URL uses plain HTTP instead of HTTPS. Data transmitted "
                    "over HTTP is unencrypted and vulnerable to interception."
                ),
                evidence=f"Scheme: {anatomy['protocol']}:// on port {anatomy['port']}",
                remediation="Enforce HTTPS with TLS 1.2+ and redirect all HTTP traffic to HTTPS.",
                module="URL Analyzer",
            )
        )

    # 2. Raw IP address instead of domain name
    if hostname and _is_ip_host(hostname) and hostname not in {"127.0.0.1", "::1"}:
        findings.append(
            make_finding(
                title="Raw IP Address Used Instead of Domain Name",
                category="Suspicious URL Indicator",
                owasp="A05:2021 - Security Misconfiguration",
                severity="Low",
                affected_url=url,
                description=(
                    "Accessing services via a raw IP address instead of a verified domain "
                    "name is common in suspicious/phishing URLs and complicates TLS certificate validation."
                ),
                evidence=f"Hostname: {hostname}",
                remediation="Serve the application through a registered domain name with a valid TLS certificate.",
                module="URL Analyzer",
            )
        )

    # 3. Multiple / excessive subdomains
    if hostname and not _is_ip_host(hostname):
        labels = [part for part in hostname.split(".") if part]
        if len(labels) >= 4:
            findings.append(
                make_finding(
                    title="Deeply Nested Subdomain Structure",
                    category="Suspicious URL Indicator",
                    owasp="A05:2021 - Security Misconfiguration",
                    severity="Low",
                    affected_url=url,
                    description=(
                        "The URL uses multiple nested subdomains, a pattern sometimes "
                        "leveraged to mimic trusted domains or obscure origin boundaries."
                    ),
                    evidence=f"Host labels ({len(labels)}): {hostname}",
                    remediation="Verify domain ownership and avoid deceptive multi-level subdomain naming.",
                    module="URL Analyzer",
                )
            )

    # 4. Long or complex URL
    if len(url) > 120 or len(anatomy["query_params"]) > 6:
        findings.append(
            make_finding(
                title="Unusually Long or Complex URL",
                category="Suspicious URL Indicator",
                owasp="A04:2021 - Insecure Design",
                severity="Info",
                affected_url=url,
                description=(
                    "Long URLs or numerous query parameters increase parameter-tampering "
                    "surface and may leak sensitive state via browser history or Referer headers."
                ),
                evidence=f"URL length: {len(url)} chars; Query parameters: {len(anatomy['query_params'])}",
                remediation="Prefer POST bodies for complex payloads and avoid placing sensitive data in URL query strings.",
                module="URL Analyzer",
            )
        )

    # 5. Path traversal indicator in URL path/query
    if "../" in decoded_url or "..\\" in decoded_url:
        findings.append(
            make_finding(
                title="Path Traversal Sequence Detected in URL",
                category="URL & Path Hygiene",
                owasp="A01:2021 - Broken Access Control",
                severity="Medium",
                affected_url=url,
                description=(
                    "The URL contains parent-directory traversal indicators ('../' or '..\\\\'). "
                    "Ensure the server normalizes and restricts filesystem paths."
                ),
                evidence=f"Decoded URL path/query: {decoded_url}",
                remediation="Canonicalize file paths server-side and enforce an allowlist against a safe base directory.",
                module="URL Analyzer",
            )
        )

    # 6. Encoded suspicious characters
    if re.search(r"%3c|%3e|%27|%22|%00", url, re.IGNORECASE):
        findings.append(
            make_finding(
                title="Suspicious Percent-Encoded Characters in URL",
                category="Suspicious URL Indicator",
                owasp="A03:2021 - Injection",
                severity="Low",
                affected_url=url,
                description=(
                    "The URL contains percent-encoded characters commonly associated with "
                    "markup, quotes, or null-byte filtering tests."
                ),
                evidence=f"Raw URL: {url}",
                remediation="Apply strict server-side input validation and context-aware output encoding.",
                module="URL Analyzer",
            )
        )

    # 7. Open-redirect parameter & suspicious query value patterns
    query_dict = parse_qs(parsed.query, keep_blank_values=True)
    for param, values in query_dict.items():
        lowered_param = param.lower()
        for val in values:
            if lowered_param in OPEN_REDIRECT_PARAMS and re.match(
                r"^(https?:)?//", val.strip(), re.IGNORECASE
            ):
                findings.append(
                    make_finding(
                        title="Potential Open Redirect Parameter Pattern",
                        category="URL Parameter Hygiene",
                        owasp="A01:2021 - Broken Access Control",
                        severity="Medium",
                        affected_url=url,
                        description=(
                            f"Query parameter '{param}' carries an external URL target. "
                            "If unvalidated server-side, this can enable open-redirect phishing."
                        ),
                        evidence=f"{param}={val}",
                        remediation="Restrict redirect targets to relative paths or an explicit allowlist of trusted domains.",
                        module="URL Analyzer",
                    )
                )

            decoded_val = unquote(val)
            for label, pattern, owasp_ref in SUSPICIOUS_PARAM_PATTERNS:
                if pattern.search(decoded_val):
                    findings.append(
                        make_finding(
                            title=label,
                            category="URL Parameter Hygiene",
                            owasp=owasp_ref,
                            severity="Medium",
                            affected_url=url,
                            description=(
                                f"Parameter '{param}' contains characters or syntax resembling "
                                "an injection pattern."
                            ),
                            evidence=f"{param}={decoded_val[:120]}",
                            remediation="Validate parameter types server-side and use parameterized queries / HTML escaping.",
                            module="URL Analyzer",
                        )
                    )

    return {"anatomy": anatomy, "findings": findings}
