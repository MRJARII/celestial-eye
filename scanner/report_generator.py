"""Standalone HTML Security Assessment Report generator for Celestial Eye."""

import html
from typing import Any, Dict, List


def _esc(value: Any) -> str:
    return html.escape(str(value if value is not None else "—"), quote=True)


def generate_html_report(scan_data: Dict[str, Any]) -> str:
    """Render a self-contained downloadable HTML report from a scan result."""
    summary = scan_data.get("summary", {})
    findings: List[Dict[str, Any]] = scan_data.get("findings", [])
    anatomy = scan_data.get("url_anatomy", {})
    header_matrix = scan_data.get("header_matrix", [])
    cookies = scan_data.get("cookies", [])
    tls = scan_data.get("tls_summary", {})

    severity_badge_colors = {
        "Critical": "#ff3b5c",
        "High": "#ff7a45",
        "Medium": "#f5b700",
        "Low": "#38bdf8",
        "Info": "#94a3b8",
    }

    findings_rows = []
    for idx, item in enumerate(findings, start=1):
        sev = item.get("severity", "Info")
        color = severity_badge_colors.get(sev, "#94a3b8")
        findings_rows.append(
            f"""
            <tr>
              <td>{idx}</td>
              <td><span class="badge" style="background:{color}22;color:{color};border:1px solid {color}55">{_esc(sev)}</span></td>
              <td><strong>{_esc(item.get('title'))}</strong><br><small class="muted">{_esc(item.get('owasp'))} · {_esc(item.get('module'))}</small></td>
              <td><code>{_esc(item.get('affected_url'))}</code></td>
              <td>{_esc(item.get('description'))}<br><small class="evidence">Evidence: <code>{_esc(item.get('evidence'))}</code></small></td>
              <td>{_esc(item.get('remediation'))}</td>
            </tr>
            """
        )

    if not findings_rows:
        findings_rows.append(
            '<tr><td colspan="6" style="text-align:center;color:#22c55e;">No issues detected for the selected checks.</td></tr>'
        )

    header_rows = []
    for h in header_matrix:
        st = h.get("status", "Missing")
        st_color = "#22c55e" if st == "Present" else ("#f5b700" if st == "Weak" else "#ff7a45")
        header_rows.append(
            f"<tr><td>{_esc(h.get('header'))}</td>"
            f"<td><span style='color:{st_color};font-weight:600'>{_esc(st)}</span></td>"
            f"<td><code>{_esc(h.get('value'))}</code></td></tr>"
        )

    cookie_rows = []
    for c in cookies:
        cookie_rows.append(
            f"<tr><td><strong>{_esc(c.get('name'))}</strong></td>"
            f"<td>{'Yes' if c.get('secure') else 'No'}</td>"
            f"<td>{'Yes' if c.get('httponly') else 'No'}</td>"
            f"<td>{_esc(c.get('samesite'))}</td></tr>"
        )
    if not cookie_rows:
        cookie_rows.append('<tr><td colspan="4" class="muted">No Set-Cookie headers observed.</td></tr>')

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>Celestial Eye Security Report — {_esc(scan_data.get('target_url'))}</title>
  <style>
    body {{ font-family: 'Segoe UI', Arial, sans-serif; background:#0b1220; color:#e2e8f0; margin:0; padding:32px; }}
    .container {{ max-width:1120px; margin:0 auto; }}
    .header {{ background:linear-gradient(135deg,#111c33,#162647); border:1px solid #263b66; border-radius:12px; padding:24px 28px; margin-bottom:24px; }}
    h1 {{ margin:0 0 6px; font-size:24px; color:#38bdf8; }}
    .meta {{ color:#94a3b8; font-size:13px; line-height:1.6; }}
    .cards {{ display:grid; grid-template-columns:repeat(5,1fr); gap:12px; margin-bottom:24px; }}
    .card {{ background:#111c33; border:1px solid #22345a; border-radius:10px; padding:14px 16px; text-align:center; }}
    .card .num {{ font-size:26px; font-weight:700; }}
    .card .lbl {{ font-size:12px; color:#94a3b8; text-transform:uppercase; letter-spacing:.05em; }}
    section {{ background:#111c33; border:1px solid #22345a; border-radius:12px; padding:20px 24px; margin-bottom:20px; }}
    h2 {{ margin:0 0 14px; font-size:17px; color:#7dd3fc; border-bottom:1px solid #1e3156; padding-bottom:8px; }}
    table {{ width:100%; border-collapse:collapse; font-size:13px; }}
    th, td {{ text-align:left; padding:10px 12px; border-bottom:1px solid #1e3156; vertical-align:top; }}
    th {{ color:#94a3b8; font-weight:600; background:#0f192e; }}
    code {{ background:#0a101d; padding:2px 6px; border-radius:4px; color:#a5f3fc; word-break:break-all; }}
    .badge {{ display:inline-block; padding:3px 9px; border-radius:999px; font-size:11px; font-weight:700; }}
    .muted {{ color:#94a3b8; }}
    .evidence {{ color:#cbd5e1; display:inline-block; margin-top:4px; }}
    .grid-2 {{ display:grid; grid-template-columns:1fr 1fr; gap:16px; }}
    footer {{ text-align:center; color:#64748b; font-size:12px; margin-top:24px; }}
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <h1>Celestial Eye — OWASP Web Security Assessment Report</h1>
      <div class="meta">
        <strong>Target URL:</strong> {_esc(scan_data.get('target_url'))}<br>
        <strong>Scan ID:</strong> {_esc(scan_data.get('scan_id'))} &nbsp;|&nbsp;
        <strong>Started:</strong> {_esc(scan_data.get('started_at'))} &nbsp;|&nbsp;
        <strong>Completed:</strong> {_esc(scan_data.get('completed_at'))} &nbsp;|&nbsp;
        <strong>Header Engine:</strong> {_esc(scan_data.get('header_engine'))} &nbsp;|&nbsp;
        <strong>Posture Score:</strong> {_esc(summary.get('security_score', 100))}/100
      </div>
    </div>

    <div class="cards">
      <div class="card"><div class="num" style="color:#ff3b5c">{_esc(summary.get('Critical', 0))}</div><div class="lbl">Critical</div></div>
      <div class="card"><div class="num" style="color:#ff7a45">{_esc(summary.get('High', 0))}</div><div class="lbl">High</div></div>
      <div class="card"><div class="num" style="color:#f5b700">{_esc(summary.get('Medium', 0))}</div><div class="lbl">Medium</div></div>
      <div class="card"><div class="num" style="color:#38bdf8">{_esc(summary.get('Low', 0))}</div><div class="lbl">Low</div></div>
      <div class="card"><div class="num" style="color:#94a3b8">{_esc(summary.get('Info', 0))}</div><div class="lbl">Info</div></div>
    </div>

    <section>
      <h2>Detected Findings &amp; Remediation ({len(findings)})</h2>
      <table>
        <thead>
          <tr><th>#</th><th>Severity</th><th>Vulnerability / OWASP</th><th>Affected URL</th><th>Details &amp; Evidence</th><th>Recommended Fix</th></tr>
        </thead>
        <tbody>{''.join(findings_rows)}</tbody>
      </table>
    </section>

    <div class="grid-2">
      <section>
        <h2>URL Structure Breakdown</h2>
        <table>
          <tr><th>Protocol</th><td>{_esc(anatomy.get('protocol'))}</td></tr>
          <tr><th>Domain</th><td>{_esc(anatomy.get('domain'))}</td></tr>
          <tr><th>Port</th><td>{_esc(anatomy.get('port'))}</td></tr>
          <tr><th>Path</th><td><code>{_esc(anatomy.get('path'))}</code></td></tr>
          <tr><th>Query Params</th><td>{len(anatomy.get('query_params', []))}</td></tr>
        </table>
      </section>
      <section>
        <h2>SSL / TLS Inspection</h2>
        <table>
          <tr><th>TLS Enabled</th><td>{'Yes' if tls.get('enabled') else 'No'}</td></tr>
          <tr><th>Protocol</th><td>{_esc(tls.get('protocol'))}</td></tr>
          <tr><th>Subject</th><td>{_esc(tls.get('subject'))}</td></tr>
          <tr><th>Issuer</th><td>{_esc(tls.get('issuer'))}</td></tr>
          <tr><th>Expires</th><td>{_esc(tls.get('expires_at'))}</td></tr>
        </table>
      </section>
    </div>

    <section>
      <h2>Security Headers Matrix</h2>
      <table>
        <thead><tr><th>Header</th><th>Status</th><th>Observed Value</th></tr></thead>
        <tbody>{''.join(header_rows)}</tbody>
      </table>
    </section>

    <section>
      <h2>Cookie Security Flags</h2>
      <table>
        <thead><tr><th>Cookie Name</th><th>Secure</th><th>HttpOnly</th><th>SameSite</th></tr></thead>
        <tbody>{''.join(cookie_rows)}</tbody>
      </table>
    </section>

    <footer>
      Generated by Celestial Eye — OWASP Based Web Security Reconnaissance &amp; Vulnerability Analysis System.<br>
      Intended exclusively for authorized security testing and educational use.
    </footer>
  </div>
</body>
</html>
"""
