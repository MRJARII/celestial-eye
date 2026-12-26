"""Celestial Eye — Flask Backend & API Server."""

import os
from flask import Flask, Response, jsonify, make_response, render_template, request

from scanner.engine import ScanManager
from scanner.header_analyzer import java_runtime_status
from scanner.report_generator import generate_html_report

app = Flask(__name__)
scan_manager = ScanManager()


@app.route("/")
def index() -> str:
    """Render the Celestial Eye main dashboard UI."""
    return render_template("index.html")


@app.route("/api/health", methods=["GET"])
def api_health() -> Response:
    """Return service health and Java HeaderAnalyzer runtime status."""
    return jsonify(
        {
            "status": "ok",
            "service": "Celestial Eye Web Security Analyzer",
            "java": java_runtime_status(),
        }
    )


@app.route("/api/scan/start", methods=["POST"])
def api_start_scan():
    """Start a new authorized security analysis session."""
    payload = request.get_json(silent=True) or {}
    target_url = (payload.get("target_url") or "").strip()
    authorized = bool(payload.get("authorized"))
    options = payload.get("options") or {}

    if not authorized:
        return (
            jsonify(
                {
                    "error": (
                        "Authorization confirmation is required. Only scan systems "
                        "you own or have explicit permission to test."
                    )
                }
            ),
            400,
        )

    try:
        session = scan_manager.start_scan(target_url, options=options, run_async=True)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    return jsonify(session), 202


@app.route("/api/scan/<scan_id>/status", methods=["GET"])
def api_scan_status(scan_id: str):
    """Fetch real-time scan progress, logs, and findings."""
    session = scan_manager.get_scan(scan_id)
    if session is None:
        return jsonify({"error": "Scan session not found."}), 404
    return jsonify(session)


@app.route("/api/scans", methods=["GET"])
def api_list_scans():
    """List recent scan sessions."""
    return jsonify({"scans": scan_manager.list_scans()})


@app.route("/api/scan/<scan_id>/report", methods=["GET"])
def api_download_report(scan_id: str):
    """Generate and download a standalone HTML report for a scan."""
    session = scan_manager.get_scan(scan_id)
    if session is None:
        return jsonify({"error": "Scan session not found."}), 404

    html_content = generate_html_report(session)
    response = make_response(html_content)
    response.headers["Content-Type"] = "text/html; charset=utf-8"
    response.headers["Content-Disposition"] = (
        f'attachment; filename="celestial-eye-report-{scan_id}.html"'
    )
    return response


@app.route("/demo-target")
def demo_target():
    """Local sandboxed demo page with intentional misconfigurations for testing."""
    html_page = """<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><title>Demo Practice App</title></head>
<body>
  <h1>Local Practice Web Application (Demo Target)</h1>
  <p>This built-in local page demonstrates common configuration findings for Celestial Eye.</p>
  <form method="POST" action="/demo-target">
    <label>Username: <input type="text" name="username"></label><br>
    <label>Password: <input type="password" name="password"></label><br>
    <button type="submit">Demo Login</button>
  </form>
</body>
</html>"""
    resp = make_response(html_page)
    resp.headers["X-Powered-By"] = "Demo-Framework/1.0"
    resp.headers["Access-Control-Allow-Origin"] = "*"
    # Intentionally omit Secure, HttpOnly, and SameSite for educational scanner demo
    resp.headers.add("Set-Cookie", "demo_session=practice_token_123; Path=/")
    return resp


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    app.run(host="127.0.0.1", port=port, debug=False)
