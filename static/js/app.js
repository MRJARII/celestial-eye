(() => {
  const scanForm = document.getElementById("scanForm");
  const targetUrlInput = document.getElementById("targetUrl");
  const authorizedCheck = document.getElementById("authorizedCheck");
  const startScanBtn = document.getElementById("startScanBtn");
  const useDemoBtn = document.getElementById("useDemoBtn");
  const formError = document.getElementById("formError");

  const javaStatusBadge = document.getElementById("javaStatusBadge");
  const scanIdLabel = document.getElementById("scanIdLabel");
  const downloadReportBtn = document.getElementById("downloadReportBtn");
  const phaseLabel = document.getElementById("phaseLabel");
  const progressPct = document.getElementById("progressPct");
  const progressBar = document.getElementById("progressBar");
  const telemetryLog = document.getElementById("telemetryLog");

  const kpiScore = document.getElementById("kpiScore");
  const kpiCritical = document.getElementById("kpiCritical");
  const kpiHigh = document.getElementById("kpiHigh");
  const kpiMedium = document.getElementById("kpiMedium");
  const kpiLow = document.getElementById("kpiLow");
  const kpiInfo = document.getElementById("kpiInfo");

  const findingsContainer = document.getElementById("findingsContainer");
  const findingsSearch = document.getElementById("findingsSearch");
  const severityFilter = document.getElementById("severityFilter");
  const urlAnatomyContainer = document.getElementById("urlAnatomyContainer");
  const headersTableBody = document.getElementById("headersTableBody");
  const disclosureTableBody = document.getElementById("disclosureTableBody");
  const cookiesTableBody = document.getElementById("cookiesTableBody");
  const tlsTableBody = document.getElementById("tlsTableBody");
  const historyTableBody = document.getElementById("historyTableBody");

  let currentScan = null;
  let pollTimer = null;

  function escHtml(str) {
    return String(str ?? "")
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#39;");
  }

  function showError(msg) {
    if (!msg) {
      formError.hidden = true;
      formError.textContent = "";
      return;
    }
    formError.hidden = false;
    formError.textContent = msg;
  }

  async function checkHealth() {
    try {
      const res = await fetch("/api/health");
      const data = await res.json();
      const j = data.java || {};
      if (j.java_available && (j.class_compiled || j.javac_available)) {
        javaStatusBadge.textContent = "Header Engine: Java Analyzer Ready";
      } else {
        javaStatusBadge.textContent = "Header Engine: Python Fallback Active";
      }
    } catch {
      javaStatusBadge.textContent = "Header Engine: Offline";
    }
  }

  function setActiveTab(tabId) {
    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.tab === tabId);
    });
    document.querySelectorAll(".tab-content").forEach((pane) => {
      pane.classList.toggle("active", pane.id === tabId);
    });
  }

  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => setActiveTab(btn.dataset.tab));
  });

  document.querySelectorAll(".sev-filter").forEach((card) => {
    card.addEventListener("click", () => {
      severityFilter.value = card.dataset.sev;
      setActiveTab("findingsTab");
      renderFindings();
    });
  });

  findingsSearch.addEventListener("input", renderFindings);
  severityFilter.addEventListener("change", renderFindings);

  useDemoBtn.addEventListener("click", () => {
    targetUrlInput.value = `${window.location.origin}/demo-target`;
    authorizedCheck.checked = true;
    showError("");
  });

  function renderFindings() {
    if (!currentScan) return;
    const all = currentScan.findings || [];
    const sevVal = severityFilter.value;
    const query = findingsSearch.value.trim().toLowerCase();

    const filtered = all.filter((f) => {
      if (sevVal !== "ALL" && f.severity !== sevVal) return false;
      if (!query) return true;
      return (
        (f.title || "").toLowerCase().includes(query) ||
        (f.owasp || "").toLowerCase().includes(query) ||
        (f.module || "").toLowerCase().includes(query) ||
        (f.description || "").toLowerCase().includes(query)
      );
    });

    if (!filtered.length) {
      findingsContainer.innerHTML = `<div class="empty-state">${
        all.length
          ? "No findings match the current filter."
          : "No security issues detected for the selected checks."
      }</div>`;
      return;
    }

    findingsContainer.innerHTML = filtered
      .map((f) => {
        const sev = escHtml(f.severity);
        return `
          <article class="finding-card sev-border-${sev}">
            <div class="finding-top">
              <span class="finding-title">${escHtml(f.title)}</span>
              <span class="badge sev-${sev}">${sev}</span>
            </div>
            <div class="finding-meta">
              <span>${escHtml(f.owasp)}</span> · <span>Module: ${escHtml(f.module)}</span> · <code>${escHtml(f.affected_url)}</code>
            </div>
            <p class="finding-desc">${escHtml(f.description)}</p>
            <div class="finding-box"><strong>Evidence:</strong> <code>${escHtml(f.evidence)}</code></div>
            <div class="finding-box"><strong>Remediation:</strong> ${escHtml(f.remediation)}</div>
          </article>
        `;
      })
      .join("");
  }

  function renderUrlAnatomy(anatomy) {
    if (!anatomy || !anatomy.protocol) {
      urlAnatomyContainer.innerHTML = `<div class="empty-state">URL structural breakdown unavailable.</div>`;
      return;
    }
    const params = (anatomy.query_params || [])
      .map((p) => `${p.key}=${(p.values || []).join(",")}`)
      .join("&");

    urlAnatomyContainer.innerHTML = `
      <div class="anatomy-item"><small>Protocol (Scheme)</small><code>${escHtml(anatomy.protocol)}</code></div>
      <div class="anatomy-item"><small>Domain / Host</small><code>${escHtml(anatomy.domain)}</code></div>
      <div class="anatomy-item"><small>Port</small><code>${escHtml(anatomy.port)}</code></div>
      <div class="anatomy-item"><small>Path</small><code>${escHtml(anatomy.path)}</code></div>
      <div class="anatomy-item"><small>Query Parameters (${(anatomy.query_params || []).length})</small><code>${escHtml(params || "None")}</code></div>
      <div class="anatomy-item"><small>Fragment / URL Length</small><code>${escHtml(anatomy.fragment || "None")} (${escHtml(anatomy.length)} chars)</code></div>
    `;
  }

  function renderHeaders(matrix, disclosures) {
    if (!matrix || !matrix.length) {
      headersTableBody.innerHTML = `<tr><td colspan="3" class="muted">No header data collected.</td></tr>`;
    } else {
      headersTableBody.innerHTML = matrix
        .map((row) => {
          const cls =
            row.status === "Present"
              ? "color:#22c55e"
              : row.status === "Weak"
              ? "color:#f5b700"
              : "color:#ff7a45";
          return `<tr>
            <td>${escHtml(row.header)}</td>
            <td><strong style="${cls}">${escHtml(row.status)}</strong></td>
            <td><code>${escHtml(row.value)}</code></td>
          </tr>`;
        })
        .join("");
    }

    const discEntries = Object.entries(disclosures || {});
    if (!discEntries.length) {
      disclosureTableBody.innerHTML = `<tr><td colspan="2" class="muted">No server disclosure headers detected.</td></tr>`;
    } else {
      disclosureTableBody.innerHTML = discEntries
        .map(([k, v]) => `<tr><td><code>${escHtml(k)}</code></td><td><code>${escHtml(v)}</code></td></tr>`)
        .join("");
    }
  }

  function renderCookiesAndTls(cookies, tls) {
    if (!cookies || !cookies.length) {
      cookiesTableBody.innerHTML = `<tr><td colspan="4" class="muted">No Set-Cookie headers observed.</td></tr>`;
    } else {
      cookiesTableBody.innerHTML = cookies
        .map(
          (c) => `<tr>
            <td><strong>${escHtml(c.name)}</strong></td>
            <td>${c.secure ? "Yes" : "No"}</td>
            <td>${c.httponly ? "Yes" : "No"}</td>
            <td>${escHtml(c.samesite)}</td>
          </tr>`
        )
        .join("");
    }

    if (!tls || !("enabled" in tls)) {
      tlsTableBody.innerHTML = `<tr><td class="muted">No SSL/TLS inspection data collected.</td></tr>`;
    } else {
      tlsTableBody.innerHTML = `
        <tr><th>TLS Enabled</th><td>${tls.enabled ? "Yes" : "No"}</td></tr>
        <tr><th>Protocol</th><td>${escHtml(tls.protocol)}</td></tr>
        <tr><th>Subject</th><td><code>${escHtml(tls.subject)}</code></td></tr>
        <tr><th>Issuer</th><td><code>${escHtml(tls.issuer)}</code></td></tr>
        <tr><th>Expires</th><td>${escHtml(tls.expires_at)}</td></tr>
      `;
    }
  }

  function renderScan(scan) {
    currentScan = scan;
    scanIdLabel.textContent = `Scan: ${scan.scan_id}`;
    phaseLabel.textContent = scan.current_phase || "Running...";
    progressPct.textContent = `${scan.progress || 0}%`;
    progressBar.style.width = `${scan.progress || 0}%`;

    const logs = scan.logs || [];
    telemetryLog.innerHTML = logs
      .map((line) => `<div class="log-line">${escHtml(line)}</div>`)
      .join("");
    telemetryLog.scrollTop = telemetryLog.scrollHeight;

    const sum = scan.summary || {};
    kpiScore.textContent = sum.security_score ?? 100;
    kpiCritical.textContent = sum.Critical ?? 0;
    kpiHigh.textContent = sum.High ?? 0;
    kpiMedium.textContent = sum.Medium ?? 0;
    kpiLow.textContent = sum.Low ?? 0;
    kpiInfo.textContent = sum.Info ?? 0;

    renderFindings();
    renderUrlAnatomy(scan.url_anatomy);
    renderHeaders(scan.header_matrix, scan.disclosures);
    renderCookiesAndTls(scan.cookies, scan.tls_summary);

    if (scan.status === "completed") {
      downloadReportBtn.classList.remove("disabled");
      downloadReportBtn.setAttribute("aria-disabled", "false");
      downloadReportBtn.href = `/api/scan/${encodeURIComponent(scan.scan_id)}/report`;
    } else {
      downloadReportBtn.classList.add("disabled");
      downloadReportBtn.setAttribute("aria-disabled", "true");
      downloadReportBtn.href = "#";
    }

    if (scan.error) {
      showError(scan.error);
    }
  }

  async function refreshHistory() {
    try {
      const res = await fetch("/api/scans");
      const data = await res.json();
      const scans = data.scans || [];
      if (!scans.length) {
        historyTableBody.innerHTML = `<tr><td colspan="7" class="muted">No scan sessions recorded yet.</td></tr>`;
        return;
      }
      historyTableBody.innerHTML = scans
        .map(
          (s) => `<tr>
            <td><code>${escHtml(s.scan_id)}</code></td>
            <td><code>${escHtml(s.target_url)}</code></td>
            <td>${escHtml(s.status)}</td>
            <td>${escHtml(s.summary?.security_score ?? "--")}/100</td>
            <td>${escHtml(s.summary?.total ?? 0)}</td>
            <td>${escHtml(s.started_at)}</td>
            <td>
              <button type="button" class="btn-ghost load-scan-btn" data-id="${escHtml(s.scan_id)}">View</button>
              <a class="btn-ghost" href="/api/scan/${encodeURIComponent(s.scan_id)}/report">HTML</a>
            </td>
          </tr>`
        )
        .join("");

      document.querySelectorAll(".load-scan-btn").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const resScan = await fetch(`/api/scan/${encodeURIComponent(btn.dataset.id)}/status`);
          if (resScan.ok) {
            renderScan(await resScan.json());
            setActiveTab("findingsTab");
          }
        });
      });
    } catch {
      // ignore transient poll failures
    }
  }

  async function pollScan(scanId) {
    if (pollTimer) clearInterval(pollTimer);
    const tick = async () => {
      try {
        const res = await fetch(`/api/scan/${encodeURIComponent(scanId)}/status`);
        if (!res.ok) return;
        const scan = await res.json();
        renderScan(scan);
        if (scan.status === "completed" || scan.status === "failed") {
          clearInterval(pollTimer);
          pollTimer = null;
          startScanBtn.disabled = false;
          refreshHistory();
        }
      } catch {
        // keep polling unless stopped
      }
    };
    await tick();
    pollTimer = setInterval(tick, 700);
  }

  scanForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    showError("");
    const targetUrl = targetUrlInput.value.trim();
    if (!targetUrl) {
      showError("Please enter a target URL.");
      return;
    }
    if (!authorizedCheck.checked) {
      showError("Please confirm you are authorized to assess this target.");
      return;
    }

    startScanBtn.disabled = true;
    try {
      const res = await fetch("/api/scan/start", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          target_url: targetUrl,
          authorized: true,
          options: {
            url_analysis: document.getElementById("optUrl").checked,
            headers: document.getElementById("optHeaders").checked,
            cookies: document.getElementById("optCookies").checked,
            ssl_tls: document.getElementById("optSsl").checked,
            surface_audit: document.getElementById("optSurface").checked,
          },
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        showError(data.error || "Failed to start scan.");
        startScanBtn.disabled = false;
        return;
      }
      renderScan(data);
      pollScan(data.scan_id);
    } catch (err) {
      showError(`Network error: ${err.message}`);
      startScanBtn.disabled = false;
    }
  });

  checkHealth();
  refreshHistory();
})();
