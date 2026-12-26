# Celestial Eye — OWASP Web Security Reconnaissance & Vulnerability Analysis System

**Celestial Eye** is an educational and authorized-use web security analysis dashboard built with **Python (Flask + Requests)**, **Java (`HeaderAnalyzer.java`)**, and an interactive **HTML/CSS/JavaScript** frontend.

> **Authorized Use Only:** This tool performs passive and non-destructive security configuration auditing (URL anatomy, HTTP security headers, cookie flags, SSL/TLS inspection, and HTML form/surface hygiene). Only run scans against applications you own or have explicit permission to assess.

## Project Structure

```text
celestial-eye/
├── app.py                      # Flask server, API endpoints, and built-in /demo-target practice page
├── requirements.txt            # Python dependencies (flask, requests, pytest)
├── java_analyzer/
│   └── HeaderAnalyzer.java     # Java 11+ HTTP security header & disclosure analyzer
├── scanner/
│   ├── engine.py               # Threaded scan orchestrator and session manager
│   ├── url_analyzer.py         # URL structure parser and suspicious URL detector
│   ├── header_analyzer.py      # Security header, CSP, CORS, and disclosure analyzer (Java + Python fallback)
│   ├── cookie_analyzer.py      # Set-Cookie Secure, HttpOnly, SameSite inspector
│   ├── ssl_analyzer.py         # SSL/TLS certificate expiry and protocol checker
│   ├── surface_analyzer.py     # Passive HTML form, mixed-content, and public metadata auditor
│   └── report_generator.py     # Standalone downloadable HTML report generator
├── templates/
│   └── index.html              # Dashboard UI
├── static/
│   ├── css/styles.css          # Dark SOC dashboard styling
│   └── js/app.js               # Live polling, filtering, URL anatomy, and history UI
└── tests/
    └── test_scanner.py         # Automated unit & Flask integration tests
```

## Setup & Running Locally

1. **Install Python dependencies:**
   ```bash
   cd celestial-eye
   pip install -r requirements.txt
   ```

2. **(Optional) Compile the Java Header Analyzer module (JDK 11+):**
   ```bash
   javac java_analyzer/HeaderAnalyzer.java
   ```
   If `javac`/`java` is not installed on the system, Celestial Eye automatically uses its built-in Python `requests` fallback for header analysis.

3. **Run the Flask Dashboard:**
   ```bash
   python app.py
   ```
   Open `http://127.0.0.1:5000` in your browser. You can click **Use Local Demo Target** to scan the built-in `/demo-target` practice page offline.

4. **Run Tests:**
   ```bash
   pytest -v
   ```
