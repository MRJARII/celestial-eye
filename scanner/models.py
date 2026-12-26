"""Shared data structures and helpers for Celestial Eye findings."""

from dataclasses import asdict, dataclass
from typing import Any, Dict

SEVERITY_ORDER = {
    "Critical": 0,
    "High": 1,
    "Medium": 2,
    "Low": 3,
    "Info": 4,
}


@dataclass
class Finding:
    """Represents a single security observation or configuration issue."""

    title: str
    category: str
    owasp: str
    severity: str
    affected_url: str
    description: str
    evidence: str
    remediation: str
    module: str

    def to_dict(self) -> Dict[str, Any]:
        """Serialize the finding to a JSON-friendly dictionary."""
        return asdict(self)


def make_finding(
    *,
    title: str,
    category: str,
    owasp: str,
    severity: str,
    affected_url: str,
    description: str,
    evidence: str,
    remediation: str,
    module: str,
) -> Dict[str, Any]:
    """Create a validated Finding dictionary."""
    normalized_severity = severity if severity in SEVERITY_ORDER else "Info"
    return Finding(
        title=title,
        category=category,
        owasp=owasp,
        severity=normalized_severity,
        affected_url=affected_url,
        description=description,
        evidence=evidence,
        remediation=remediation,
        module=module,
    ).to_dict()
