"""Cookie security and session flag analyzer."""

from typing import Any, Dict, List

from scanner.models import make_finding


def parse_set_cookie(raw_cookie: str) -> Dict[str, Any]:
    """Parse a Set-Cookie header value into cookie name and security flags."""
    parts = [segment.strip() for segment in raw_cookie.split(";") if segment.strip()]
    name_val = parts[0] if parts else "unknown"
    cookie_name = name_val.split("=", 1)[0].strip() if "=" in name_val else name_val

    lowered_attrs = [attr.lower() for attr in parts[1:]]
    has_secure = "secure" in lowered_attrs
    has_httponly = "httponly" in lowered_attrs
    samesite_val = None
    for attr in parts[1:]:
        if attr.lower().startswith("samesite="):
            samesite_val = attr.split("=", 1)[1].strip()
            break

    return {
        "name": cookie_name,
        "secure": has_secure,
        "httponly": has_httponly,
        "samesite": samesite_val or "Missing",
        "raw": raw_cookie,
    }


def analyze_cookies(set_cookie_headers: List[str], target_url: str) -> Dict[str, Any]:
    """Check Secure, HttpOnly, and SameSite flags across all Set-Cookie headers."""
    parsed_cookies: List[Dict[str, Any]] = []
    findings: List[Dict[str, Any]] = []

    for raw_cookie in set_cookie_headers:
        info = parse_set_cookie(raw_cookie)
        parsed_cookies.append(info)
        missing_flags: List[str] = []

        if not info["secure"]:
            missing_flags.append("Secure")
        if not info["httponly"]:
            missing_flags.append("HttpOnly")
        if info["samesite"] == "Missing":
            missing_flags.append("SameSite")

        if missing_flags:
            severity = (
                "High"
                if ("Secure" in missing_flags and "HttpOnly" in missing_flags)
                else "Medium"
            )
            findings.append(
                make_finding(
                    title=f"Insecure Cookie Configuration: '{info['name']}'",
                    category="Cookie & Session Security",
                    owasp="A07:2021 - Identification and Authentication Failures",
                    severity=severity,
                    affected_url=target_url,
                    description=(
                        f"Cookie '{info['name']}' is missing security attribute(s): "
                        f"{', '.join(missing_flags)}. Weak cookie attributes increase risk "
                        "of session hijacking via script access, sniffing, or CSRF."
                    ),
                    evidence=f"Set-Cookie: {raw_cookie}",
                    remediation=(
                        f"Set Secure, HttpOnly, and SameSite=Lax (or Strict) on cookie '{info['name']}'."
                    ),
                    module="Cookie Analyzer",
                )
            )
        elif info["samesite"].lower() == "none" and not info["secure"]:
            findings.append(
                make_finding(
                    title=f"Cookie '{info['name']}' Uses SameSite=None Without Secure",
                    category="Cookie & Session Security",
                    owasp="A05:2021 - Security Misconfiguration",
                    severity="Medium",
                    affected_url=target_url,
                    description="Browsers reject or warn on SameSite=None cookies lacking the Secure flag.",
                    evidence=f"Set-Cookie: {raw_cookie}",
                    remediation="Add the Secure attribute whenever SameSite=None is required.",
                    module="Cookie Analyzer",
                )
            )

    return {"cookies": parsed_cookies, "findings": findings}
