"""Threaded scan orchestrator for Celestial Eye."""

import threading
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import requests

from scanner.cookie_analyzer import analyze_cookies
from scanner.header_analyzer import analyze_headers
from scanner.models import SEVERITY_ORDER
from scanner.ssl_analyzer import analyze_ssl_tls
from scanner.surface_analyzer import analyze_surface
from scanner.url_analyzer import analyze_url, normalize_url

SEVERITY_WEIGHTS = {
    "Critical": 25,
    "High": 15,
    "Medium": 8,
    "Low": 3,
    "Info": 0,
}


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


class ScanManager:
    """Manages active and recent scan sessions in memory."""

    def __init__(self, max_history: int = 25) -> None:
        self._scans: Dict[str, Dict[str, Any]] = {}
        self._order: List[str] = []
        self._lock = threading.Lock()
        self._max_history = max_history

    def start_scan(
        self,
        raw_url: str,
        options: Optional[Dict[str, bool]] = None,
        run_async: bool = True,
    ) -> Dict[str, Any]:
        """Validate target URL, create a scan session, and run checks."""
        normalized_url = normalize_url(raw_url)
        opts = {
            "url_analysis": True,
            "headers": True,
            "cookies": True,
            "ssl_tls": True,
            "surface_audit": True,
        }
        if options:
            for key in opts:
                if key in options:
                    opts[key] = bool(options[key])

        scan_id = uuid.uuid4().hex[:10]
        session: Dict[str, Any] = {
            "scan_id": scan_id,
            "target_url": normalized_url,
            "options": opts,
            "status": "running",
            "progress": 5,
            "current_phase": "Initializing scan session",
            "started_at": _utc_now(),
            "completed_at": None,
            "error": None,
            "header_engine": "pending",
            "http_status": None,
            "url_anatomy": {},
            "header_matrix": [],
            "raw_headers": {},
            "disclosures": {},
            "cookies": [],
            "tls_summary": {},
            "surface_summary": {},
            "findings": [],
            "logs": [f"[{_utc_now()}] Session {scan_id} initialized for {normalized_url}"],
            "summary": {
                "Critical": 0,
                "High": 0,
                "Medium": 0,
                "Low": 0,
                "Info": 0,
                "total": 0,
                "security_score": 100,
            },
        }

        with self._lock:
            self._scans[scan_id] = session
            self._order.insert(0, scan_id)
            while len(self._order) > self._max_history:
                old_id = self._order.pop()
                self._scans.pop(old_id, None)

        if run_async:
            thread = threading.Thread(
                target=self._execute_scan, args=(scan_id,), daemon=True
            )
            thread.start()
        else:
            self._execute_scan(scan_id)

        return self.get_scan(scan_id) or session

    def get_scan(self, scan_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            data = self._scans.get(scan_id)
            if data is None:
                return None
            return {
                **data,
                "findings": list(data["findings"]),
                "logs": list(data["logs"]),
                "header_matrix": list(data["header_matrix"]),
                "cookies": list(data["cookies"]),
                "summary": dict(data["summary"]),
            }

    def list_scans(self) -> List[Dict[str, Any]]:
        with self._lock:
            items = []
            for sid in self._order:
                s = self._scans.get(sid)
                if not s:
                    continue
                items.append(
                    {
                        "scan_id": s["scan_id"],
                        "target_url": s["target_url"],
                        "status": s["status"],
                        "progress": s["progress"],
                        "started_at": s["started_at"],
                        "completed_at": s["completed_at"],
                        "http_status": s["http_status"],
                        "summary": dict(s["summary"]),
                    }
                )
            return items

    def _update(
        self,
        scan_id: str,
        *,
        progress: Optional[int] = None,
        phase: Optional[str] = None,
        log: Optional[str] = None,
        add_findings: Optional[List[Dict[str, Any]]] = None,
        **fields: Any,
    ) -> None:
        with self._lock:
            s = self._scans.get(scan_id)
            if not s:
                return
            if progress is not None:
                s["progress"] = progress
            if phase is not None:
                s["current_phase"] = phase
            if log:
                s["logs"].append(f"[{_utc_now()}] {log}")
            if add_findings:
                s["findings"].extend(add_findings)
                s["findings"].sort(
                    key=lambda item: SEVERITY_ORDER.get(item.get("severity", "Info"), 4)
                )
                s["summary"] = self._compute_summary(s["findings"])
            for k, v in fields.items():
                s[k] = v

    @staticmethod
    def _compute_summary(findings: List[Dict[str, Any]]) -> Dict[str, int]:
        counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
        penalty = 0
        for f in findings:
            sev = f.get("severity", "Info")
            if sev in counts:
                counts[sev] += 1
            penalty += SEVERITY_WEIGHTS.get(sev, 0)
        score = max(0, 100 - penalty)
        return {
            **counts,
            "total": len(findings),
            "security_score": score,
        }

    def _execute_scan(self, scan_id: str) -> None:
        scan = self.get_scan(scan_id)
        if not scan:
            return
        target_url = scan["target_url"]
        opts = scan["options"]

        try:
            # Step 1: URL Structure & Suspicious URL Analysis
            if opts["url_analysis"]:
                self._update(
                    scan_id,
                    progress=20,
                    phase="Analyzing URL structure and parameters",
                    log="Running URL Structure & Suspicious Pattern Analyzer...",
                )
                url_res = analyze_url(target_url)
                self._update(
                    scan_id,
                    url_anatomy=url_res["anatomy"],
                    add_findings=url_res["findings"],
                    log=f"URL anatomy parsed ({len(url_res['findings'])} observation(s)).",
                )

            # Step 2: Fetch HTTP Response (used for Headers, Cookies, Surface)
            self._update(
                scan_id,
                progress=38,
                phase="Sending HTTP reconnaissance request",
                log=f"Requesting HTTP headers and document from {target_url}...",
            )
            resp = requests.get(
                target_url,
                timeout=12,
                allow_redirects=True,
                headers={"User-Agent": "CelestialEye-Scanner/1.0"},
            )
            normalized_headers = {k.lower(): v for k, v in resp.headers.items()}
            raw_cookies: List[str] = []
            if hasattr(resp.raw, "headers") and hasattr(resp.raw.headers, "getlist"):
                raw_cookies = resp.raw.headers.getlist("Set-Cookie")
            elif "set-cookie" in normalized_headers:
                raw_cookies = [normalized_headers["set-cookie"]]

            prefetched = {
                "engine": "python-requests-fallback",
                "status_code": resp.status_code,
                "final_url": resp.url,
                "headers": normalized_headers,
                "set_cookies": raw_cookies,
            }
            self._update(
                scan_id,
                http_status=resp.status_code,
                log=f"Received HTTP {resp.status_code} from {resp.url}.",
            )

            # Step 3: Header Analysis (Java module if available, else Python)
            if opts["headers"]:
                self._update(
                    scan_id,
                    progress=55,
                    phase="Analyzing HTTP security headers & CORS",
                    log="Running Security Header & Disclosure Analyzer...",
                )
                # Try Java analyzer first if available; fallback to prefetched response
                from scanner.header_analyzer import java_runtime_status

                java_stat = java_runtime_status()
                if java_stat["java_available"] and (
                    java_stat["class_compiled"] or java_stat["javac_available"]
                ):
                    hdr_res = analyze_headers(target_url, prefer_java=True)
                else:
                    hdr_res = analyze_headers(
                        target_url, prefetched=prefetched, prefer_java=False
                    )

                self._update(
                    scan_id,
                    header_engine=hdr_res["engine"],
                    header_matrix=hdr_res["header_matrix"],
                    raw_headers=hdr_res["raw_headers"],
                    disclosures=hdr_res["disclosures"],
                    add_findings=hdr_res["findings"],
                    log=(
                        f"Header analysis complete via {hdr_res['engine']} "
                        f"({len(hdr_res['findings'])} finding(s))."
                    ),
                )
                raw_cookies = hdr_res.get("set_cookies") or raw_cookies

            # Step 4: Cookie Security Analysis
            if opts["cookies"]:
                self._update(
                    scan_id,
                    progress=70,
                    phase="Inspecting cookie security flags",
                    log="Evaluating Set-Cookie Secure, HttpOnly, and SameSite flags...",
                )
                cookie_res = analyze_cookies(raw_cookies, resp.url)
                self._update(
                    scan_id,
                    cookies=cookie_res["cookies"],
                    add_findings=cookie_res["findings"],
                    log=f"Inspected {len(cookie_res['cookies'])} cookie(s).",
                )

            # Step 5: SSL/TLS Inspection
            if opts["ssl_tls"]:
                self._update(
                    scan_id,
                    progress=82,
                    phase="Inspecting SSL/TLS certificate & protocol",
                    log="Checking TLS handshake, protocol version, and certificate expiry...",
                )
                ssl_res = analyze_ssl_tls(resp.url)
                self._update(
                    scan_id,
                    tls_summary=ssl_res["tls_summary"],
                    add_findings=ssl_res["findings"],
                    log=f"TLS status: {ssl_res['tls_summary'].get('protocol')}.",
                )

            # Step 6: Passive Surface & Form Hygiene Audit
            if opts["surface_audit"]:
                self._update(
                    scan_id,
                    progress=92,
                    phase="Auditing HTML forms, mixed content & public posture",
                    log="Running passive surface & form hygiene audit...",
                )
                surf_res = analyze_surface(resp.url, resp.text)
                self._update(
                    scan_id,
                    surface_summary={
                        "forms_found": surf_res["forms_found"],
                        "public_files": surf_res["public_files"],
                    },
                    add_findings=surf_res["findings"],
                    log=f"Surface audit complete ({surf_res['forms_found']} form(s) inspected).",
                )

            self._update(
                scan_id,
                progress=100,
                status="completed",
                phase="Scan completed — Report ready",
                completed_at=_utc_now(),
                log="All selected checks finished. Downloadable HTML report is ready.",
            )
        except requests.RequestException as exc:
            self._update(
                scan_id,
                progress=100,
                status="failed",
                phase="Target unreachable",
                completed_at=_utc_now(),
                error=f"HTTP request failed: {exc}",
                log=f"ERROR: Could not reach target URL ({exc}).",
            )
        except Exception as exc:
            self._update(
                scan_id,
                progress=100,
                status="failed",
                phase="Scan aborted due to error",
                completed_at=_utc_now(),
                error=str(exc),
                log=f"ERROR: Unexpected scan failure ({exc}).",
            )
