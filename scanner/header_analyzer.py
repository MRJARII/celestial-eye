"""HTTP Security Header, CORS, and Information Disclosure Analyzer.

Uses the Java HeaderAnalyzer module when a Java runtime/compiler is present,
with a seamless Python requests fallback so the scanner runs everywhere.
"""

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional

import requests

from scanner.models import make_finding

JAVA_DIR = Path(__file__).resolve().parent.parent / "java_analyzer"
JAVA_SOURCE = JAVA_DIR / "HeaderAnalyzer.java"
JAVA_CLASS = JAVA_DIR / "HeaderAnalyzer.class"

REQUIRED_SECURITY_HEADERS = {
    "content-security-policy": {
        "display": "Content-Security-Policy (CSP)",
        "severity": "High",
        "owasp": "A05:2021 - Security Misconfiguration",
        "description": (
            "Content-Security-Policy helps prevent Cross-Site Scripting (XSS) and "
            "unauthorized script or resource loading."
        ),
        "remediation": "Add a restrictive Content-Security-Policy header such as \"default-src 'self'; object-src 'none'\".",
    },
    "strict-transport-security": {
        "display": "Strict-Transport-Security (HSTS)",
        "severity": "Medium",
        "owasp": "A02:2021 - Cryptographic Failures",
        "description": (
            "HSTS instructs browsers to enforce HTTPS connections and helps protect "
            "against SSL-stripping and Man-in-the-Middle attacks."
        ),
        "remediation": "Set \"Strict-Transport-Security: max-age=31536000; includeSubDomains\" on HTTPS responses.",
    },
    "x-frame-options": {
        "display": "X-Frame-Options",
        "severity": "Medium",
        "owasp": "A05:2021 - Security Misconfiguration",
        "description": (
            "X-Frame-Options protects users against clickjacking by restricting whether "
            "the site can be framed."
        ),
        "remediation": "Set \"X-Frame-Options: DENY\" or \"SAMEORIGIN\" (and/or CSP frame-ancestors).",
    },
    "x-content-type-options": {
        "display": "X-Content-Type-Options",
        "severity": "Low",
        "owasp": "A05:2021 - Security Misconfiguration",
        "description": (
            "Missing X-Content-Type-Options allows browsers to MIME-sniff responses away "
            "from the declared Content-Type."
        ),
        "remediation": "Set \"X-Content-Type-Options: nosniff\".",
    },
    "referrer-policy": {
        "display": "Referrer-Policy",
        "severity": "Low",
        "owasp": "A05:2021 - Security Misconfiguration",
        "description": (
            "Referrer-Policy controls how much URL referrer information is shared when "
            "navigating to external origins."
        ),
        "remediation": "Set \"Referrer-Policy: strict-origin-when-cross-origin\" or \"no-referrer\".",
    },
    "permissions-policy": {
        "display": "Permissions-Policy",
        "severity": "Low",
        "owasp": "A05:2021 - Security Misconfiguration",
        "description": (
            "Permissions-Policy restricts browser APIs such as camera, microphone, "
            "and geolocation."
        ),
        "remediation": "Add a Permissions-Policy header disabling unused browser features (e.g. \"geolocation=(), camera=()\").",
    },
}

DISCLOSURE_HEADERS = {
    "server": "Web server software/version exposed",
    "x-powered-by": "Backend runtime/framework exposed",
    "x-aspnet-version": "ASP.NET framework version exposed",
    "x-generator": "CMS or generator technology exposed",
}


def java_runtime_status() -> Dict[str, Any]:
    """Report availability of Java runtime/compiler and compiled HeaderAnalyzer."""
    java_bin = shutil.which("java")
    javac_bin = shutil.which("javac")
    return {
        "java_available": bool(java_bin),
        "javac_available": bool(javac_bin),
        "class_compiled": JAVA_CLASS.exists(),
        "source_exists": JAVA_SOURCE.exists(),
    }


def _ensure_java_compiled() -> bool:
    if JAVA_CLASS.exists():
        return True
    javac_bin = shutil.which("javac")
    if not javac_bin or not JAVA_SOURCE.exists():
        return False
    try:
        proc = subprocess.run(
            [javac_bin, str(JAVA_SOURCE)],
            cwd=str(JAVA_DIR),
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        return proc.returncode == 0 and JAVA_CLASS.exists()
    except (OSError, subprocess.SubprocessError):
        return False


def _run_java_header_analyzer(target_url: str) -> Optional[Dict[str, Any]]:
    java_bin = shutil.which("java")
    if not java_bin or not _ensure_java_compiled():
        return None
    try:
        proc = subprocess.run(
            [java_bin, "-cp", str(JAVA_DIR), "HeaderAnalyzer", target_url],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            return None
        payload = json.loads(proc.stdout.strip())
        if "error" in payload:
            return None
        return payload
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        return None


def _fetch_headers_python(target_url: str) -> Dict[str, Any]:
    resp = requests.get(
        target_url,
        timeout=12,
        allow_redirects=True,
        headers={"User-Agent": "CelestialEye-Scanner/1.0"},
    )
    normalized = {k.lower(): v for k, v in resp.headers.items()}
    raw_cookies: List[str] = []
    if hasattr(resp.raw, "headers") and hasattr(resp.raw.headers, "getlist"):
        raw_cookies = resp.raw.headers.getlist("Set-Cookie")
    elif "set-cookie" in normalized:
        raw_cookies = [normalized["set-cookie"]]

    return {
        "engine": "python-requests-fallback",
        "status_code": resp.status_code,
        "final_url": resp.url,
        "headers": normalized,
        "set_cookies": raw_cookies,
    }


def analyze_headers(
    target_url: str,
    prefetched: Optional[Dict[str, Any]] = None,
    prefer_java: bool = True,
) -> Dict[str, Any]:
    """Analyze security headers, CSP strength, CORS, and information disclosure."""
    probe = None
    if prefer_java and prefetched is None:
        probe = _run_java_header_analyzer(target_url)

    if probe is None:
        probe = prefetched if prefetched is not None else _fetch_headers_python(target_url)

    headers: Dict[str, str] = {
        k.lower(): v for k, v in (probe.get("headers") or {}).items()
    }
    final_url = probe.get("final_url") or target_url
    findings: List[Dict[str, Any]] = []
    header_matrix: List[Dict[str, str]] = []

    # 1. Missing or weak security headers
    for key, meta in REQUIRED_SECURITY_HEADERS.items():
        val = headers.get(key)
        if not val:
            header_matrix.append(
                {"header": meta["display"], "status": "Missing", "value": "—"}
            )
            findings.append(
                make_finding(
                    title=f"Missing Security Header: {meta['display']}",
                    category="Security Headers",
                    owasp=meta["owasp"],
                    severity=meta["severity"],
                    affected_url=final_url,
                    description=meta["description"],
                    evidence=f"Response header '{key}' was not present.",
                    remediation=meta["remediation"],
                    module="Header Analyzer",
                )
            )
            continue

        status = "Present"
        if key == "content-security-policy":
            lowered = val.lower()
            if "*" in lowered or "'unsafe-inline'" in lowered or "'unsafe-eval'" in lowered:
                status = "Weak"
                findings.append(
                    make_finding(
                        title="Permissive Content-Security-Policy (CSP) Configuration",
                        category="Security Headers",
                        owasp="A05:2021 - Security Misconfiguration",
                        severity="Medium",
                        affected_url=final_url,
                        description=(
                            "The Content-Security-Policy header uses wildcards (*) or unsafe "
                            "directives ('unsafe-inline' / 'unsafe-eval'), reducing XSS protection."
                        ),
                        evidence=f"Content-Security-Policy: {val}",
                        remediation="Remove wildcard sources and 'unsafe-inline'/'unsafe-eval'; use nonces or strict hashes.",
                        module="Header Analyzer",
                    )
                )
        elif key == "x-frame-options":
            if val.strip().upper() not in {"DENY", "SAMEORIGIN"}:
                status = "Weak"
                findings.append(
                    make_finding(
                        title="Non-Standard X-Frame-Options Value",
                        category="Security Headers",
                        owasp="A05:2021 - Security Misconfiguration",
                        severity="Low",
                        affected_url=final_url,
                        description="X-Frame-Options should be set to DENY or SAMEORIGIN.",
                        evidence=f"X-Frame-Options: {val}",
                        remediation="Update X-Frame-Options to DENY or SAMEORIGIN.",
                        module="Header Analyzer",
                    )
                )
        elif key == "x-content-type-options" and val.strip().lower() != "nosniff":
            status = "Weak"
            findings.append(
                make_finding(
                    title="Invalid X-Content-Type-Options Value",
                    category="Security Headers",
                    owasp="A05:2021 - Security Misconfiguration",
                    severity="Low",
                    affected_url=final_url,
                    description="X-Content-Type-Options must be set to 'nosniff'.",
                    evidence=f"X-Content-Type-Options: {val}",
                    remediation="Set X-Content-Type-Options to 'nosniff'.",
                    module="Header Analyzer",
                )
            )

        header_matrix.append({"header": meta["display"], "status": status, "value": val})

    # 2. CORS wildcard check
    acao = headers.get("access-control-allow-origin")
    if acao and acao.strip() == "*":
        findings.append(
            make_finding(
                title="Overly Permissive CORS Policy (Wildcard Origin)",
                category="CORS Configuration",
                owasp="A05:2021 - Security Misconfiguration",
                severity="Medium",
                affected_url=final_url,
                description=(
                    "Access-Control-Allow-Origin is set to '*', allowing any external origin "
                    "to read responses."
                ),
                evidence=f"Access-Control-Allow-Origin: {acao}",
                remediation="Restrict Access-Control-Allow-Origin to explicit trusted origins unless the API is intentionally public.",
                module="Header Analyzer",
            )
        )

    # 3. Information disclosure headers
    disclosures: Dict[str, str] = {}
    for key, reason in DISCLOSURE_HEADERS.items():
        if key in headers:
            disclosures[key] = headers[key]
            findings.append(
                make_finding(
                    title=f"Information Disclosure via '{key}' Header",
                    category="Information Disclosure",
                    owasp="A05:2021 - Security Misconfiguration",
                    severity="Low",
                    affected_url=final_url,
                    description=(
                        f"{reason}. Exposing server or framework versions helps attackers "
                        "fingerprint known software vulnerabilities."
                    ),
                    evidence=f"{key}: {headers[key]}",
                    remediation=f"Remove or obfuscate the '{key}' response header in your web server or framework config.",
                    module="Header Analyzer",
                )
            )

    return {
        "engine": probe.get("engine", "python-requests-fallback"),
        "status_code": probe.get("status_code"),
        "final_url": final_url,
        "raw_headers": headers,
        "header_matrix": header_matrix,
        "disclosures": disclosures,
        "set_cookies": probe.get("set_cookies", []),
        "findings": findings,
    }
