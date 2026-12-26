"""SSL/TLS certificate and transport configuration analyzer."""

import socket
import ssl
from datetime import datetime, timezone
from typing import Any, Dict, List
from urllib.parse import urlparse

from scanner.models import make_finding

DEPRECATED_TLS_VERSIONS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"}


def _flatten_x509_name(name_tuple: Any) -> str:
    parts: List[str] = []
    for rdn in name_tuple or ():
        for key, value in rdn:
            parts.append(f"{key}={value}")
    return ", ".join(parts)


def analyze_ssl_tls(target_url: str) -> Dict[str, Any]:
    """Inspect SSL/TLS certificate validity, expiry, and negotiated TLS version."""
    parsed = urlparse(target_url)
    scheme = parsed.scheme.lower()
    hostname = parsed.hostname or ""
    port = parsed.port or (443 if scheme == "https" else 80)
    findings: List[Dict[str, Any]] = []

    if scheme != "https":
        return {
            "tls_summary": {
                "enabled": False,
                "protocol": "None (HTTP)",
                "subject": "—",
                "issuer": "—",
                "expires_at": "—",
                "days_remaining": None,
            },
            "findings": [
                make_finding(
                    title="TLS/SSL Encryption Not Enabled on Target URL",
                    category="SSL/TLS Configuration",
                    owasp="A02:2021 - Cryptographic Failures",
                    severity="Low" if hostname in {"localhost", "127.0.0.1", "::1"} else "High",
                    affected_url=target_url,
                    description=(
                        "Target endpoint uses unencrypted HTTP rather than HTTPS/TLS, "
                        "exposing traffic to eavesdropping and Man-in-the-Middle attacks."
                    ),
                    evidence=f"Scheme: {scheme}, Port: {port}",
                    remediation="Provision a valid TLS certificate and enforce HTTPS across all endpoints.",
                    module="SSL/TLS Analyzer",
                )
            ],
        }

    context = ssl.create_default_context()
    tls_summary: Dict[str, Any] = {
        "enabled": True,
        "protocol": "Unknown",
        "subject": "—",
        "issuer": "—",
        "expires_at": "—",
        "days_remaining": None,
    }

    try:
        with socket.create_connection((hostname, port), timeout=8) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert() or {}
                protocol = ssock.version() or "Unknown"
                tls_summary["protocol"] = protocol
                tls_summary["subject"] = _flatten_x509_name(cert.get("subject")) or hostname
                tls_summary["issuer"] = _flatten_x509_name(cert.get("issuer")) or "Unknown"

                not_after_raw = cert.get("notAfter")
                if not_after_raw:
                    expiry = datetime.strptime(
                        not_after_raw, "%b %d %H:%M:%S %Y %Z"
                    ).replace(tzinfo=timezone.utc)
                    days_left = (expiry - datetime.now(timezone.utc)).days
                    tls_summary["expires_at"] = expiry.strftime("%Y-%m-%d %H:%M UTC")
                    tls_summary["days_remaining"] = days_left

                    if days_left < 0:
                        findings.append(
                            make_finding(
                                title="Expired SSL/TLS Certificate",
                                category="SSL/TLS Configuration",
                                owasp="A02:2021 - Cryptographic Failures",
                                severity="Critical",
                                affected_url=target_url,
                                description="The server's TLS certificate has expired.",
                                evidence=f"notAfter: {tls_summary['expires_at']}",
                                remediation="Renew and install a valid TLS certificate immediately.",
                                module="SSL/TLS Analyzer",
                            )
                        )
                    elif days_left <= 30:
                        findings.append(
                            make_finding(
                                title="SSL/TLS Certificate Expiring Soon",
                                category="SSL/TLS Configuration",
                                owasp="A02:2021 - Cryptographic Failures",
                                severity="Low",
                                affected_url=target_url,
                                description=f"The TLS certificate expires in {days_left} day(s).",
                                evidence=f"notAfter: {tls_summary['expires_at']}",
                                remediation="Automate certificate renewal (e.g., ACME/Let's Encrypt).",
                                module="SSL/TLS Analyzer",
                            )
                        )

                if protocol in DEPRECATED_TLS_VERSIONS:
                    findings.append(
                        make_finding(
                            title=f"Deprecated TLS Protocol Negotiated ({protocol})",
                            category="SSL/TLS Configuration",
                            owasp="A02:2021 - Cryptographic Failures",
                            severity="High",
                            affected_url=target_url,
                            description=(
                                f"Server negotiated {protocol}, which is deprecated and vulnerable "
                                "to protocol downgrade and cryptographic attacks."
                            ),
                            evidence=f"Negotiated protocol: {protocol}",
                            remediation="Disable SSLv3, TLS 1.0, and TLS 1.1; enable TLS 1.2 and TLS 1.3.",
                            module="SSL/TLS Analyzer",
                        )
                    )
    except ssl.SSLCertVerificationError as exc:
        findings.append(
            make_finding(
                title="SSL/TLS Certificate Verification Failed",
                category="SSL/TLS Configuration",
                owasp="A02:2021 - Cryptographic Failures",
                severity="High",
                affected_url=target_url,
                description="The server presented an untrusted, self-signed, or mismatched TLS certificate.",
                evidence=str(exc),
                remediation="Install a certificate issued by a trusted CA matching the target hostname.",
                module="SSL/TLS Analyzer",
            )
        )
    except (OSError, ssl.SSLError, ValueError) as exc:
        findings.append(
            make_finding(
                title="Unable to Inspect SSL/TLS Handshake",
                category="SSL/TLS Configuration",
                owasp="A02:2021 - Cryptographic Failures",
                severity="Info",
                affected_url=target_url,
                description="TLS handshake could not be completed during inspection.",
                evidence=str(exc),
                remediation="Verify port 443 reachability and server TLS configuration.",
                module="SSL/TLS Analyzer",
            )
        )

    return {"tls_summary": tls_summary, "findings": findings}
