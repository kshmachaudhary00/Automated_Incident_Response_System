/* All interactive SOC module controllers */

const AIRS_MODULES = (() => {
  const { escapeHtml, formatDate, severityBadge, request, showToast, confirmAction } = AIRS_API;

  function isAdmin() {
    const user = AIRS_API.getUser();
    return user && user.role === "admin";
  }

  function showModal(title, bodyHtml, footerHtml = '<button type="button" class="btn btn-secondary" data-bs-dismiss="modal">Close</button>') {
    document.getElementById("sharedModalTitle").textContent = title;
    document.getElementById("sharedModalBody").innerHTML = bodyHtml;
    document.getElementById("sharedModalFooter").innerHTML = footerHtml;
    bootstrap.Modal.getOrCreateInstance(document.getElementById("sharedModal")).show();
  }

  function hideModal() {
    const modal = bootstrap.Modal.getInstance(document.getElementById("sharedModal"));
    if (modal) modal.hide();
  }

  function statusBadge(status) {
    const s = escapeHtml(status || "Unknown");
    const map = {
      Successful: "badge-success-soft",
      Resolved: "badge-success-soft",
      Closed: "badge-success-soft",
      sent: "badge-success-soft",
      active: "badge-severity-Critical",
      Pending: "badge-severity-Medium",
      "Pending Approval": "badge-severity-Medium",
      simulated: "badge-info-soft",
      Approved: "badge-info-soft",
      Responding: "badge-info-soft",
      Investigating: "badge-severity-High",
      Failed: "badge-severity-Critical",
      Rejected: "badge-severity-High",
      failed: "badge-severity-Critical",
      "Rolled Back": "badge-demo",
      unblocked: "badge-success-soft",
    };
    const cls = map[status] || "bg-secondary";
    return `<span class="badge ${cls}">${s}</span>`;
  }

  /* 1. OVERVIEW */
  async function renderOverview(container) {
    const data = await request("/api/dashboard/stats");
    const k = data.kpis;
    const modeBadge = document.getElementById("responseModeBadge");
    if (modeBadge) {
      modeBadge.innerHTML = `<i class="bi bi-cpu me-1"></i> MODE: ${escapeHtml((data.response_mode || "simulation").toUpperCase())}`;
    }

    container.innerHTML = `
      <div class="row g-3 mb-4">
        <div class="col-6 col-md-3 col-xl-3">
          <div class="kpi-card">
            <div class="kpi-label">Total Alerts</div>
            <div class="kpi-value text-info">${k.total_alerts}</div>
          </div>
        </div>
        <div class="col-6 col-md-3 col-xl-3">
          <div class="kpi-card">
            <div class="kpi-label">Critical Alerts</div>
            <div class="kpi-value text-danger">${k.critical_alerts}</div>
          </div>
        </div>
        <div class="col-6 col-md-3 col-xl-3">
          <div class="kpi-card">
            <div class="kpi-label">High Alerts</div>
            <div class="kpi-value" style="color: var(--airs-high);">${k.high_alerts}</div>
          </div>
        </div>
        <div class="col-6 col-md-3 col-xl-3">
          <div class="kpi-card">
            <div class="kpi-label">Medium / Low Alerts</div>
            <div class="kpi-value"><span class="text-warning">${k.medium_alerts}</span> <small class="text-secondary fs-6">/</small> <span class="text-success">${k.low_alerts}</span></div>
          </div>
        </div>
        <div class="col-6 col-md-3 col-xl-3">
          <div class="kpi-card">
            <div class="kpi-label">Active Incidents</div>
            <div class="kpi-value text-warning">${k.active_incidents}</div>
          </div>
        </div>
        <div class="col-6 col-md-3 col-xl-3">
          <div class="kpi-card">
            <div class="kpi-label">Blocked IPs</div>
            <div class="kpi-value text-danger">${k.blocked_ips}</div>
          </div>
        </div>
        <div class="col-6 col-md-3 col-xl-3">
          <div class="kpi-card">
            <div class="kpi-label">Successful Actions</div>
            <div class="kpi-value text-success">${k.successful_response_actions}</div>
          </div>
        </div>
        <div class="col-6 col-md-3 col-xl-3">
          <div class="kpi-card">
            <div class="kpi-label">Pending Approvals</div>
            <div class="kpi-value text-primary">${k.pending_approvals}</div>
          </div>
        </div>
        <div class="col-6 col-md-3 col-xl-3">
          <div class="kpi-card">
            <div class="kpi-label">Archived Log Events</div>
            <div class="kpi-value text-info">${k.total_log_events}</div>
          </div>
        </div>
      </div>

      <div class="row g-3 mb-4">
        <div class="col-lg-6">
          <div class="soc-card h-100">
            <h6 class="fw-semibold mb-3">Alerts by Severity</h6>
            <div class="chart-container"><canvas id="chartSeverity"></canvas></div>
          </div>
        </div>
        <div class="col-lg-6">
          <div class="soc-card h-100">
            <h6 class="fw-semibold mb-3">Alerts Over Time (7 Days)</h6>
            <div class="chart-container"><canvas id="chartOverTime"></canvas></div>
          </div>
        </div>
        <div class="col-lg-6">
          <div class="soc-card h-100">
            <h6 class="fw-semibold mb-3">Incident Status Distribution</h6>
            <div class="chart-container"><canvas id="chartIncidents"></canvas></div>
          </div>
        </div>
        <div class="col-lg-6">
          <div class="soc-card h-100">
            <h6 class="fw-semibold mb-3">Response Action Statistics</h6>
            <div class="chart-container"><canvas id="chartActions"></canvas></div>
          </div>
        </div>
      </div>

      <div class="soc-card">
        <div class="d-flex justify-content-between align-items-center mb-3">
          <h6 class="fw-semibold mb-0">Recent Security Activity</h6>
          <small class="text-secondary">Live database feed (DEMO entries labeled)</small>
        </div>
        <div class="table-responsive">
          <table class="table table-soc table-hover align-middle mb-0">
            <thead>
              <tr>
                <th>Timestamp</th>
                <th>Alert ID</th>
                <th>Source IP</th>
                <th>Severity</th>
                <th>Status</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              ${
                data.recent_activity.length
                  ? data.recent_activity
                      .map(
                        (r) => `
                  <tr>
                    <td class="small text-secondary">${formatDate(r.timestamp)}</td>
                    <td class="code-mono">
                      <a href="#" class="text-info text-decoration-none overview-alert-link" data-id="${r.id}">${escapeHtml(r.alert_code)}</a>
                      ${r.is_demo ? '<span class="badge badge-demo ms-1">DEMO</span>' : ""}
                    </td>
                    <td class="code-mono">${escapeHtml(r.source_ip)}</td>
                    <td>${severityBadge(r.severity)}</td>
                    <td>${statusBadge(r.status)}</td>
                    <td class="small">${escapeHtml(r.action)}</td>
                  </tr>`
                      )
                      .join("")
                  : `<tr><td colspan="6" class="empty-state">No alerts recorded yet. Click "Generate Demo Alert" to test the pipeline.</td></tr>`
              }
            </tbody>
          </table>
        </div>
      </div>
    `;

    AIRS_CHARTS.renderSeverityChart("chartSeverity", data.charts.alerts_by_severity);
    AIRS_CHARTS.renderAlertsOverTimeChart("chartOverTime", data.charts.alerts_over_time);
    AIRS_CHARTS.renderIncidentStatusChart("chartIncidents", data.charts.incident_status_distribution);
    AIRS_CHARTS.renderResponseActionChart("chartActions", data.charts.response_action_statistics);

    container.querySelectorAll(".overview-alert-link").forEach((el) => {
      el.addEventListener("click", (e) => {
        e.preventDefault();
        openAlertDetail(el.dataset.id);
      });
    });
  }

  /* 2. ALERTS */
  let alertState = { page: 1, q: "", severity: "", status: "" };

  async function renderAlerts(container) {
    const params = new URLSearchParams({
      page: alertState.page,
      per_page: 12,
      q: alertState.q,
      severity: alertState.severity,
      status: alertState.status,
    });
    const data = await request(`/api/alerts?${params.toString()}`);

    container.innerHTML = `
      <div class="soc-card mb-3">
        <div class="row g-2 align-items-end">
          <div class="col-md-4">
            <label class="form-label small text-secondary">Search Alerts</label>
            <input type="text" id="alertSearchInput" class="form-control form-control-soc form-control-sm" value="${escapeHtml(alertState.q)}" placeholder="Alert ID, IP, host, description..." />
          </div>
          <div class="col-md-2">
            <label class="form-label small text-secondary">Severity</label>
            <select id="alertSevFilter" class="form-select form-select-soc form-select-sm">
              <option value="">All</option>
              ${["Critical", "High", "Medium", "Low"].map((s) => `<option value="${s}" ${alertState.severity === s ? "selected" : ""}>${s}</option>`).join("")}
            </select>
          </div>
          <div class="col-md-2">
            <label class="form-label small text-secondary">Status</label>
            <select id="alertStatusFilter" class="form-select form-select-soc form-select-sm">
              <option value="">All</option>
              ${["New", "Validated", "Investigating", "Escalated", "Resolved", "Dismissed"].map((s) => `<option value="${s}" ${alertState.status === s ? "selected" : ""}>${s}</option>`).join("")}
            </select>
          </div>
          <div class="col-md-4 d-flex gap-2 justify-content-md-end flex-wrap">
            <button class="btn btn-sm btn-outline-primary" id="applyAlertFilterBtn"><i class="bi bi-funnel me-1"></i>Filter</button>
            <button class="btn btn-sm btn-primary" id="openManualAlertBtn"><i class="bi bi-plus-lg me-1"></i>Submit Alert</button>
            <button class="btn btn-sm btn-outline-info" id="openIngestLogsBtn"><i class="bi bi-terminal me-1"></i>Ingest Logs</button>
          </div>
        </div>
      </div>

      <div class="soc-card">
        <div class="table-responsive">
          <table class="table table-soc table-hover align-middle mb-0">
            <thead>
              <tr>
                <th>Alert ID</th>
                <th>Type</th>
                <th>Source IP</th>
                <th>Target Host</th>
                <th>Source</th>
                <th>Severity</th>
                <th>Status</th>
                <th>Timestamp</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              ${
                data.items.length
                  ? data.items
                      .map(
                        (a) => `
                  <tr>
                    <td class="code-mono">${escapeHtml(a.alert_code)} ${a.is_demo ? '<span class="badge badge-demo">DEMO</span>' : ""}</td>
                    <td>${escapeHtml(a.alert_type)}</td>
                    <td class="code-mono">${escapeHtml(a.source_ip)}</td>
                    <td class="code-mono small">${escapeHtml(a.target_host || "—")}</td>
                    <td class="small">${escapeHtml(a.source)}</td>
                    <td>${severityBadge(a.severity)}</td>
                    <td>${statusBadge(a.status)}</td>
                    <td class="small text-secondary">${formatDate(a.timestamp)}</td>
                    <td>
                      <button class="btn btn-xs btn-outline-info btn-sm py-0 px-2 view-alert-btn" data-id="${a.id}">Inspect</button>
                    </td>
                  </tr>`
                      )
                      .join("")
                  : `<tr><td colspan="9" class="empty-state">No alerts match the current filter criteria.</td></tr>`
              }
            </tbody>
          </table>
        </div>
        <div class="d-flex justify-content-between align-items-center mt-3 small text-secondary">
          <span>Total: ${data.total} alerts (Page ${data.page} of ${Math.max(1, data.pages)})</span>
          <div class="btn-group btn-group-sm">
            <button class="btn btn-outline-secondary" id="alertsPrevBtn" ${data.page <= 1 ? "disabled" : ""}>Prev</button>
            <button class="btn btn-outline-secondary" id="alertsNextBtn" ${data.page >= data.pages ? "disabled" : ""}>Next</button>
          </div>
        </div>
      </div>
    `;

    document.getElementById("applyAlertFilterBtn").addEventListener("click", () => {
      alertState.page = 1;
      alertState.q = document.getElementById("alertSearchInput").value.trim();
      alertState.severity = document.getElementById("alertSevFilter").value;
      alertState.status = document.getElementById("alertStatusFilter").value;
      renderAlerts(container);
    });
    document.getElementById("alertsPrevBtn").addEventListener("click", () => {
      alertState.page = Math.max(1, alertState.page - 1);
      renderAlerts(container);
    });
    document.getElementById("alertsNextBtn").addEventListener("click", () => {
      alertState.page += 1;
      renderAlerts(container);
    });
    document.getElementById("openManualAlertBtn").addEventListener("click", () => openManualAlertModal(container));
    document.getElementById("openIngestLogsBtn").addEventListener("click", () => openLogIngestModal(container));
    container.querySelectorAll(".view-alert-btn").forEach((btn) => {
      btn.addEventListener("click", () => openAlertDetail(btn.dataset.id));
    });
  }

  /* Raw event archive */
  let logPage = 1;
  let logQuery = "";
  let securityLogsOnly = false;
  async function renderLogs(container) {
    const params = new URLSearchParams({ page: logPage, per_page: 40, q: logQuery, security_only: String(securityLogsOnly) });
    const data = await request(`/api/logs?${params.toString()}`);
    container.innerHTML = `
      <div class="soc-card">
        <div class="d-flex justify-content-between align-items-start flex-wrap gap-3 mb-3">
          <div>
            <h6 class="fw-semibold mb-1">Raw Log Archive</h6>
            <small class="text-secondary">Events arrive through the secured HTTP intake API or the optional TCP/UDP syslog receiver. Recognized threats link to their processed alert.</small>
          </div>
          <span class="badge badge-info-soft">Retention: ${data.retention_days || "configured"} days</span>
        </div>
        <div class="row g-2 align-items-end mb-3">
          <div class="col-md-6">
            <label class="form-label small text-secondary">Search raw events</label>
            <input id="logSearchInput" class="form-control form-control-soc form-control-sm" value="${escapeHtml(logQuery)}" placeholder="Message, host, or source IP" />
          </div>
          <div class="col-md-3 form-check ms-2">
            <input class="form-check-input" type="checkbox" id="securityLogsOnly" ${securityLogsOnly ? "checked" : ""} />
            <label class="form-check-label small" for="securityLogsOnly">Security events only</label>
          </div>
          <div class="col-md-2"><button id="applyLogFilterBtn" class="btn btn-sm btn-outline-primary">Search</button></div>
        </div>
        <div class="table-responsive">
          <table class="table table-soc table-hover align-middle mb-0">
            <thead><tr><th>Received</th><th>Source</th><th>Host</th><th>Source IP</th><th>Classification</th><th>Event</th></tr></thead>
            <tbody>${data.items.length ? data.items.map((item) => `
              <tr>
                <td class="small text-secondary">${formatDate(item.received_at)}</td>
                <td class="small">${escapeHtml(item.source)}</td>
                <td class="code-mono small">${escapeHtml(item.source_host || "—")}</td>
                <td class="code-mono small">${escapeHtml(item.source_ip || "—")}</td>
                <td>${item.alert_code ? `<a href="#" class="log-alert-link" data-id="${item.alert_id}">${escapeHtml(item.alert_code)}</a>` : item.is_security_event ? '<span class="badge badge-severity-High">Security event</span>' : '<span class="badge bg-secondary">Raw log</span>'}</td>
                <td class="small"><button class="btn btn-sm btn-link p-0 text-start log-event-detail" data-id="${item.id}">${escapeHtml(item.message.slice(0, 180))}${item.message.length > 180 ? "…" : ""}</button></td>
              </tr>`).join("") : '<tr><td colspan="6" class="empty-state">No archived log events match this filter.</td></tr>'}</tbody>
          </table>
        </div>
        <div class="d-flex justify-content-between align-items-center mt-3 small text-secondary">
          <span>${data.total} events · Page ${data.page} of ${Math.max(1, data.pages)}</span>
          <div class="btn-group btn-group-sm"><button id="logsPrevBtn" class="btn btn-outline-secondary" ${data.page <= 1 ? "disabled" : ""}>Prev</button><button id="logsNextBtn" class="btn btn-outline-secondary" ${data.page >= data.pages ? "disabled" : ""}>Next</button></div>
        </div>
      </div>`;
    document.getElementById("applyLogFilterBtn").addEventListener("click", () => {
      logQuery = document.getElementById("logSearchInput").value.trim();
      securityLogsOnly = document.getElementById("securityLogsOnly").checked;
      logPage = 1;
      renderLogs(container);
    });
    document.getElementById("logsPrevBtn").addEventListener("click", () => { logPage = Math.max(1, logPage - 1); renderLogs(container); });
    document.getElementById("logsNextBtn").addEventListener("click", () => { logPage += 1; renderLogs(container); });
    container.querySelectorAll(".log-alert-link").forEach((link) => link.addEventListener("click", (event) => {
      event.preventDefault();
      openAlertDetail(link.dataset.id);
    }));
    container.querySelectorAll(".log-event-detail").forEach((button) => button.addEventListener("click", () => {
      const event = data.items.find((item) => String(item.id) === button.dataset.id);
      if (event) showModal(`Raw Event ${event.id}`, `<pre class="small text-break mb-0">${escapeHtml(event.message)}\n\n${escapeHtml(JSON.stringify(event.payload || {}, null, 2))}</pre>`);
    }));
  }

  async function openAlertDetail(alertId) {
    const data = await request(`/api/alerts/${alertId}`);
    const a = data.alert;
    const tiRows = data.threat_intelligence.length
      ? data.threat_intelligence
          .map(
            (t) => `<div class="p-2 rounded border border-secondary-subtle mb-2 bg-dark bg-opacity-25 small">
              <strong>${escapeHtml(t.provider.toUpperCase())}</strong> (${escapeHtml(t.status)}) ${t.is_demo_mode ? '<span class="badge badge-demo">DEMO</span>' : ""}
              <div class="text-secondary mt-1">${escapeHtml(t.threat_summary || "")}</div>
            </div>`
          )
          .join("")
      : `<div class="small text-secondary">No threat intelligence records attached.</div>`;
    const ai = a.ai_triage;
    const aiCard = ai ? `<div class="mb-3">
      <div class="small text-secondary mb-1">AI Triage (${escapeHtml((ai.status || "unknown").toUpperCase())})</div>
      <div class="p-2 rounded bg-dark border border-secondary-subtle small"><strong>Suggested playbook:</strong> ${escapeHtml(ai.suggested_playbook || "—")} · <strong>Confidence:</strong> ${Math.round((Number(ai.confidence) || 0) * 100)}%<br>${escapeHtml(ai.summary || "")}${ai.rationale ? `<div class="text-secondary mt-1">${escapeHtml(ai.rationale)}</div>` : ""}<div class="text-secondary mt-1">Advisory only · Rules remain authoritative.</div></div>
    </div>` : "";

    showModal(
      `Alert Detail: ${a.alert_code}`,
      `
        <div class="row g-2 mb-3 small">
          <div class="col-md-6"><strong>Alert Type:</strong> ${escapeHtml(a.alert_type)}</div>
          <div class="col-md-6"><strong>Severity:</strong> ${severityBadge(a.severity)} (Combined Score: ${a.combined_score}/100)</div>
          <div class="col-md-6"><strong>Source IP:</strong> <span class="code-mono">${escapeHtml(a.source_ip)}</span></div>
          <div class="col-md-6"><strong>Destination IP:</strong> <span class="code-mono">${escapeHtml(a.destination_ip || "—")}</span></div>
          <div class="col-md-6"><strong>Target Host:</strong> <span class="code-mono">${escapeHtml(a.target_host || "—")}</span></div>
          <div class="col-md-6"><strong>Failed Attempts:</strong> ${a.failed_attempts}</div>
          <div class="col-md-6"><strong>Rule Score:</strong> ${a.rule_score} | <strong>Threat Score:</strong> ${a.threat_score}</div>
          <div class="col-md-6"><strong>Validation:</strong> ${a.validation_passed ? '<span class="text-success">Passed</span>' : '<span class="text-danger">Failed</span>'}</div>
        </div>
        <div class="mb-3">
          <div class="small text-secondary mb-1">Description</div>
          <div class="p-2 rounded bg-dark border border-secondary-subtle small">${escapeHtml(a.description)}</div>
        </div>
        <div class="mb-3">
          <div class="small text-secondary mb-1">Decision Engine Summary</div>
          <div class="p-2 rounded bg-dark border border-secondary-subtle small">${escapeHtml(a.decision_summary || "N/A")}</div>
        </div>
        ${aiCard}
        <div class="mb-2">
          <div class="small text-secondary mb-1">Threat Intelligence Checks</div>
          ${tiRows}
        </div>
      `,
      `<a href="/pages/alert-detail.html?id=${a.id}" class="btn btn-outline-info">Open Full Detail Page</a>
       <button type="button" class="btn btn-secondary" data-bs-dismiss="modal">Close</button>`
    );
  }

  function openManualAlertModal(alertsContainer) {
    showModal(
      "Submit Security Alert (Manual Ingestion)",
      `
        <form id="manualAlertForm">
          <div class="row g-3">
            <div class="col-md-6">
              <label class="form-label small">Alert Type</label>
              <select id="mAlertType" class="form-select form-select-soc" required>
                <option>Multiple failed login attempts</option>
                <option>Brute force attack</option>
                <option>Suspicious IP connection</option>
                <option>Port scanning</option>
                <option>Unauthorized access</option>
                <option>Malware detection</option>
              </select>
            </div>
            <div class="col-md-6">
              <label class="form-label small">Failed Attempts (for login rules)</label>
              <input type="number" id="mFailedAttempts" class="form-control form-control-soc" value="6" min="0" max="10000" />
            </div>
            <div class="col-md-6">
              <label class="form-label small">Source IP</label>
              <input type="text" id="mSourceIp" class="form-control form-control-soc" placeholder="185.220.101.47" required />
            </div>
            <div class="col-md-6">
              <label class="form-label small">Target Host</label>
              <input type="text" id="mTargetHost" class="form-control form-control-soc" value="srv-auth-01.corp.local" />
            </div>
            <div class="col-12">
              <label class="form-label small">Description</label>
              <textarea id="mDescription" class="form-control form-control-soc" rows="3" required placeholder="Describe observed suspicious activity..."></textarea>
            </div>
          </div>
        </form>
      `,
      `<button type="button" class="btn btn-secondary" data-bs-dismiss="modal">Cancel</button>
       <button type="button" class="btn btn-primary" id="submitManualAlertBtn">Ingest & Analyze Alert</button>`
    );

    document.getElementById("submitManualAlertBtn").addEventListener("click", async () => {
      try {
        const payload = {
          alert_type: document.getElementById("mAlertType").value,
          failed_attempts: Number(document.getElementById("mFailedAttempts").value || 0),
          source_ip: document.getElementById("mSourceIp").value.trim(),
          target_host: document.getElementById("mTargetHost").value.trim(),
          description: document.getElementById("mDescription").value.trim(),
          source: "Manual",
        };
        const res = await request("/api/alerts", { method: "POST", body: JSON.stringify(payload) });
        hideModal();
        showToast(`Alert ${res.alert.alert_code} classified as ${res.alert.severity}.`, "success");
        renderAlerts(alertsContainer);
      } catch (err) {
        showToast(err.message, "danger");
      }
    });
  }

  function openLogIngestModal(alertsContainer) {
    showModal(
      "Log Ingestion Parser",
      `
        <p class="small text-secondary">Paste SSH / Firewall / IDS log lines containing source IP addresses (e.g. <code>from 185.220.101.47</code>):</p>
        <textarea id="rawLogsInput" class="form-control form-control-soc code-mono" rows="6">Dec 03 01:40:12 srv-auth-01 sshd[4412]: Failed password for invalid user admin from 185.220.101.47 port 51234 ssh2
Dec 03 01:41:05 db-prod-02 kernel: Port scan nmap probe detected from 91.240.118.172</textarea>
      `,
      `<button type="button" class="btn btn-secondary" data-bs-dismiss="modal">Cancel</button>
       <button type="button" class="btn btn-info" id="submitLogIngestBtn">Parse & Ingest Logs</button>`
    );

    document.getElementById("submitLogIngestBtn").addEventListener("click", async () => {
      try {
        const logs = document.getElementById("rawLogsInput").value;
        const res = await request("/api/alerts/ingest-logs", {
          method: "POST",
          body: JSON.stringify({ logs }),
        });
        hideModal();
        showToast(`Archived ${res.archived_count} log event(s); created ${res.ingested_count} alert(s).`, "success");
        renderAlerts(alertsContainer);
      } catch (err) {
        showToast(err.message, "danger");
      }
    });
  }

  /* 3. INCIDENTS */
  async function renderIncidents(container) {
    const [incData, analystsData] = await Promise.all([
      request("/api/incidents?per_page=50"),
      request("/api/users/analysts"),
    ]);

    container.innerHTML = `
      <div class="soc-card">
        <div class="d-flex justify-content-between align-items-center mb-3">
          <h6 class="fw-semibold mb-0">Security Incidents (High & Critical Escalations)</h6>
          <span class="small text-secondary">Total: ${incData.total}</span>
        </div>
        <div class="table-responsive">
          <table class="table table-soc table-hover align-middle mb-0">
            <thead>
              <tr>
                <th>Incident ID</th>
                <th>Title</th>
                <th>Severity</th>
                <th>Source IP</th>
                <th>Analyst</th>
                <th>Status</th>
                <th>Response</th>
                <th>Hits</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              ${
                incData.items.length
                  ? incData.items
                      .map(
                        (inc) => `
                  <tr>
                    <td class="code-mono">${escapeHtml(inc.incident_code)} ${inc.is_demo ? '<span class="badge badge-demo">DEMO</span>' : ""}</td>
                    <td>${escapeHtml(inc.title)}</td>
                    <td>${severityBadge(inc.severity)}</td>
                    <td class="code-mono">${escapeHtml(inc.source_ip)}</td>
                    <td class="small">${escapeHtml(inc.assigned_analyst || "Unassigned")}</td>
                    <td>${statusBadge(inc.status)}</td>
                    <td class="small">${escapeHtml(inc.response_action || "—")}</td>
                    <td><span class="badge bg-secondary">${inc.occurrence_count}</span></td>
                    <td class="d-flex gap-1">
                      <button class="btn btn-sm btn-outline-info py-0 px-2 manage-inc-btn" data-id="${inc.id}">Manage</button>
                      <button class="btn btn-sm btn-outline-warning py-0 px-2 req-resp-btn" data-id="${inc.id}" data-ip="${escapeHtml(inc.source_ip)}" data-host="${escapeHtml(inc.target_host || "")}">Contain</button>
                    </td>
                  </tr>`
                      )
                      .join("")
                  : `<tr><td colspan="9" class="empty-state">No incidents created yet.</td></tr>`
              }
            </tbody>
          </table>
        </div>
      </div>
    `;

    container.querySelectorAll(".manage-inc-btn").forEach((btn) => {
      btn.addEventListener("click", () => openIncidentModal(btn.dataset.id, analystsData.items, container));
    });
    container.querySelectorAll(".req-resp-btn").forEach((btn) => {
      btn.addEventListener("click", () => openRequestResponseModal(btn.dataset.id, btn.dataset.ip, btn.dataset.host, container));
    });
  }

  async function openIncidentModal(incId, analysts, container) {
    const data = await request(`/api/incidents/${incId}`);
    const inc = data.incident;

    showModal(
      `Manage Incident: ${inc.incident_code}`,
      `
        <div class="mb-3 small">
          <div><strong>Title:</strong> ${escapeHtml(inc.title)}</div>
          <div><strong>Source IP:</strong> <span class="code-mono">${escapeHtml(inc.source_ip)}</span> | <strong>Target Host:</strong> <span class="code-mono">${escapeHtml(inc.target_host || "—")}</span></div>
          <div class="mt-2 p-2 rounded bg-dark border border-secondary-subtle">${escapeHtml(inc.description)}</div>
        </div>
        <div class="row g-3">
          <div class="col-md-6">
            <label class="form-label small">Incident Status</label>
            <select id="incStatusSelect" class="form-select form-select-soc">
              ${["Open", "Investigating", "Pending Approval", "Responding", "Resolved", "Closed"].map((s) => `<option value="${s}" ${inc.status === s ? "selected" : ""}>${s}</option>`).join("")}
            </select>
          </div>
          <div class="col-md-6">
            <label class="form-label small">Assign Analyst</label>
            <select id="incAssigneeSelect" class="form-select form-select-soc">
              <option value="">Unassigned</option>
              ${analysts.map((u) => `<option value="${u.id}" ${inc.assigned_to === u.id ? "selected" : ""}>${escapeHtml(u.username)} (${escapeHtml(u.role)})</option>`).join("")}
            </select>
          </div>
          <div class="col-12">
            <label class="form-label small">Resolution Notes</label>
            <textarea id="incNotesInput" class="form-control form-control-soc" rows="3">${escapeHtml(inc.resolution_notes || "")}</textarea>
          </div>
        </div>
      `,
      `<button type="button" class="btn btn-secondary" data-bs-dismiss="modal">Close</button>
       <button type="button" class="btn btn-primary" id="saveIncBtn">Save Incident Update</button>`
    );

    document.getElementById("saveIncBtn").addEventListener("click", async () => {
      try {
        await request(`/api/incidents/${incId}`, {
          method: "PATCH",
          body: JSON.stringify({
            status: document.getElementById("incStatusSelect").value,
            assigned_to: document.getElementById("incAssigneeSelect").value || null,
            resolution_notes: document.getElementById("incNotesInput").value,
          }),
        });
        hideModal();
        showToast(`Incident ${inc.incident_code} updated.`, "success");
        renderIncidents(container);
      } catch (err) {
        showToast(err.message, "danger");
      }
    });
  }

  function openRequestResponseModal(incidentId, ip, host, container, onDone) {
    showModal(
      "Submit Automated Containment Request",
      `
        <div class="mb-3">
          <label class="form-label small">Action Type</label>
          <select id="reqRespType" class="form-select form-select-soc">
            <option value="ip_block">IP Blocking (Firewall Containment)</option>
            <option value="host_isolation">Host Isolation (Endpoint Quarantine)</option>
          </select>
        </div>
        <div class="mb-3">
          <label class="form-label small">Target (IP or Hostname)</label>
          <input type="text" id="reqRespTarget" class="form-control form-control-soc" value="${escapeHtml(ip)}" />
        </div>
        <div class="mb-2">
          <label class="form-label small">Justification / Reason</label>
          <textarea id="reqRespReason" class="form-control form-control-soc" rows="2">Containment requested during SOC incident investigation.</textarea>
        </div>
      `,
      `<button type="button" class="btn btn-secondary" data-bs-dismiss="modal">Cancel</button>
       <button type="button" class="btn btn-warning" id="submitReqRespBtn">Submit for Admin Approval</button>`
    );

    document.getElementById("reqRespType").addEventListener("change", (e) => {
      const targetEl = document.getElementById("reqRespTarget");
      if (e.target.value === "host_isolation" && host) targetEl.value = host;
      if (e.target.value === "ip_block" && ip) targetEl.value = ip;
    });

    document.getElementById("submitReqRespBtn").addEventListener("click", async () => {
      try {
        await request("/api/responses", {
          method: "POST",
          body: JSON.stringify({
            incident_id: incidentId ? Number(incidentId) : null,
            action_type: document.getElementById("reqRespType").value,
            target: document.getElementById("reqRespTarget").value.trim(),
            reason: document.getElementById("reqRespReason").value.trim(),
          }),
        });
        hideModal();
        showToast("Response action submitted for administrator approval.", "success");
        if (onDone) onDone();
        else renderIncidents(container);
      } catch (err) {
        showToast(err.message, "danger");
      }
    });
  }

  /* 4. THREAT INTELLIGENCE */
  async function renderThreatIntel(container) {
    const hist = await request("/api/threat/history?per_page=15");
    container.innerHTML = `
      <div class="soc-card mb-3">
        <h6 class="fw-semibold mb-3">Multi-Provider Threat Intelligence Lookup</h6>
        <form id="threatCheckForm" class="row g-2 align-items-end">
          <div class="col-md-6">
            <label class="form-label small text-secondary">IP Address or URL</label>
            <input type="text" id="threatIndicatorInput" class="form-control form-control-soc" placeholder="e.g. 185.220.101.47 or https://example.com" required />
          </div>
          <div class="col-md-3">
            <label class="form-label small text-secondary">Type</label>
            <select id="threatTypeSelect" class="form-select form-select-soc">
              <option value="">Auto-detect</option>
              <option value="ip">IP Address</option>
              <option value="url">URL</option>
            </select>
          </div>
          <div class="col-md-3">
            <button type="submit" class="btn btn-primary w-100" id="runThreatCheckBtn">
              <i class="bi bi-search me-1"></i> Analyze Indicator
            </button>
          </div>
        </form>
        <div id="threatResultsArea" class="mt-3"></div>
      </div>

      <div class="soc-card">
        <h6 class="fw-semibold mb-3">Recent Threat Intelligence History</h6>
        <div class="table-responsive">
          <table class="table table-soc table-hover align-middle mb-0">
            <thead>
              <tr>
                <th>Indicator</th>
                <th>Provider</th>
                <th>Status</th>
                <th>Score / Detections</th>
                <th>Summary</th>
                <th>Checked At</th>
              </tr>
            </thead>
            <tbody>
              ${
                hist.items.length
                  ? hist.items
                      .map(
                        (h) => `
                  <tr>
                    <td class="code-mono">${escapeHtml(h.indicator)}</td>
                    <td class="text-uppercase small fw-semibold">${escapeHtml(h.provider)} ${h.is_demo_mode ? '<span class="badge badge-demo">DEMO</span>' : ""}</td>
                    <td>${statusBadge(h.status)}</td>
                    <td class="small">${
                      h.provider === "abuseipdb"
                        ? `Abuse: ${h.abuse_confidence_score ?? "—"}%`
                        : h.provider === "virustotal"
                        ? `Malicious: ${h.malicious_count ?? 0}`
                        : `Pulses: ${h.pulse_count ?? 0}`
                    }</td>
                    <td class="small text-secondary">${escapeHtml(h.threat_summary || h.error_message || "")}</td>
                    <td class="small text-secondary">${formatDate(h.checked_at)}</td>
                  </tr>`
                      )
                      .join("")
                  : `<tr><td colspan="6" class="empty-state">No threat intelligence lookups recorded yet.</td></tr>`
              }
            </tbody>
          </table>
        </div>
      </div>
    `;

    document.getElementById("threatCheckForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const btn = document.getElementById("runThreatCheckBtn");
      btn.disabled = true;
      try {
        const res = await request("/api/threat/check", {
          method: "POST",
          body: JSON.stringify({
            indicator: document.getElementById("threatIndicatorInput").value.trim(),
            indicator_type: document.getElementById("threatTypeSelect").value,
          }),
        });
        showToast(`Threat score for ${res.indicator}: ${res.aggregated_threat_score}/100`, "info");
        renderThreatIntel(container);
      } catch (err) {
        showToast(err.message, "danger");
        btn.disabled = false;
      }
    });
  }

  /* 5. RESPONSE MANAGEMENT */
  async function renderResponses(container) {
    const [respData, hostsData] = await Promise.all([
      request("/api/responses?per_page=30"),
      request("/api/hosts"),
    ]);
    const admin = isAdmin();

    container.innerHTML = `
      <div class="soc-card mb-4">
        <div class="d-flex justify-content-between align-items-center mb-3 flex-wrap gap-2">
          <div>
            <h6 class="fw-semibold mb-0">Automated Response Actions Queue</h6>
            <small class="text-secondary">Simulation mode runs safely without altering OS firewall or host network.</small>
          </div>
          <button class="btn btn-sm btn-primary" id="newManualResponseBtn">
            <i class="bi bi-plus-circle me-1"></i> New Response Request
          </button>
        </div>
        <div class="table-responsive">
          <table class="table table-soc table-hover align-middle mb-0">
            <thead>
              <tr>
                <th>Action ID</th>
                <th>Type</th>
                <th>Target</th>
                <th>Mode</th>
                <th>Status</th>
                <th>Requested By</th>
                <th>Verification / Details</th>
                <th>Controls</th>
              </tr>
            </thead>
            <tbody>
              ${
                respData.items.length
                  ? respData.items
                      .map(
                        (act) => `
                  <tr>
                    <td class="code-mono">${escapeHtml(act.action_code)}</td>
                    <td class="small">${escapeHtml(act.action_type)}</td>
                    <td class="code-mono">${escapeHtml(act.target)}</td>
                    <td><span class="badge ${act.mode === "real" ? "badge-severity-Critical" : "badge-info-soft"}">${escapeHtml(act.mode.toUpperCase())}</span></td>
                    <td>${statusBadge(act.status)}</td>
                    <td class="small">${escapeHtml(act.requester_name)}</td>
                    <td class="small text-secondary">${escapeHtml(act.execution_details || act.reason || "")}</td>
                    <td>
                      <div class="d-flex gap-1 flex-wrap">
                        ${
                          admin && act.status === "Pending"
                            ? `<button class="btn btn-sm btn-success py-0 px-2 act-approve-btn" data-id="${act.id}">Approve & Run</button>
                               <button class="btn btn-sm btn-outline-danger py-0 px-2 act-reject-btn" data-id="${act.id}">Reject</button>`
                            : ""
                        }
                        ${
                          admin && act.status === "Approved"
                            ? `<button class="btn btn-sm btn-primary py-0 px-2 act-exec-btn" data-id="${act.id}">Execute</button>`
                            : ""
                        }
                        ${
                          admin && act.status === "Successful"
                            ? `<button class="btn btn-sm btn-outline-warning py-0 px-2 act-rollback-btn" data-id="${act.id}">Rollback</button>`
                            : ""
                        }
                        ${!admin && act.status === "Pending" ? '<span class="small text-secondary">Admin required</span>' : ""}
                      </div>
                    </td>
                  </tr>`
                      )
                      .join("")
                  : `<tr><td colspan="8" class="empty-state">No response actions queued.</td></tr>`
              }
            </tbody>
          </table>
        </div>
      </div>

      <div class="soc-card">
        <h6 class="fw-semibold mb-3">Monitored Hosts & Isolation Status</h6>
        <div class="table-responsive">
          <table class="table table-soc table-hover align-middle mb-0">
            <thead>
              <tr>
                <th>Hostname</th>
                <th>IP Address</th>
                <th>OS</th>
                <th>Department</th>
                <th>Criticality</th>
                <th>Isolation Status</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              ${hostsData.items
                .map(
                  (h) => `
                <tr>
                  <td class="code-mono">${escapeHtml(h.hostname)}</td>
                  <td class="code-mono">${escapeHtml(h.ip_address)}</td>
                  <td class="small">${escapeHtml(h.os_type)}</td>
                  <td class="small">${escapeHtml(h.department)}</td>
                  <td>${severityBadge(h.criticality)}</td>
                  <td>${h.isolation_status === "normal" ? '<span class="badge badge-success-soft">Normal</span>' : `<span class="badge badge-severity-Critical">${escapeHtml(h.isolation_status)}</span>`}</td>
                  <td>
                    ${
                      admin && h.isolation_status !== "normal"
                        ? `<button class="btn btn-sm btn-outline-success py-0 px-2 restore-host-btn" data-id="${h.id}">Restore Host</button>`
                        : `<span class="small text-secondary">—</span>`
                    }
                  </td>
                </tr>`
                )
                .join("")}
            </tbody>
          </table>
        </div>
      </div>
    `;

    document.getElementById("newManualResponseBtn").addEventListener("click", () => {
      openRequestResponseModal(null, "", "", container, () => renderResponses(container));
    });

    container.querySelectorAll(".act-approve-btn").forEach((b) =>
      b.addEventListener("click", async () => {
        if (!(await confirmAction("Approve & Execute Response", "Approve and execute this containment action?"))) return;
        try {
          await request(`/api/responses/${b.dataset.id}/approve`, {
            method: "POST",
            body: JSON.stringify({ execute_now: true }),
          });
          showToast("Response action approved and executed.", "success");
          renderResponses(container);
        } catch (err) {
          showToast(err.message, "danger");
        }
      })
    );

    container.querySelectorAll(".act-reject-btn").forEach((b) =>
      b.addEventListener("click", async () => {
        if (!(await confirmAction("Reject Action", "Reject this pending response request?"))) return;
        try {
          await request(`/api/responses/${b.dataset.id}/reject`, { method: "POST", body: JSON.stringify({}) });
          showToast("Response action rejected.", "warning");
          renderResponses(container);
        } catch (err) {
          showToast(err.message, "danger");
        }
      })
    );

    container.querySelectorAll(".act-exec-btn").forEach((b) =>
      b.addEventListener("click", async () => {
        try {
          await request(`/api/responses/${b.dataset.id}/execute`, { method: "POST" });
          showToast("Response action executed.", "success");
          renderResponses(container);
        } catch (err) {
          showToast(err.message, "danger");
        }
      })
    );

    container.querySelectorAll(".act-rollback-btn").forEach((b) =>
      b.addEventListener("click", async () => {
        if (!(await confirmAction("Rollback Response", "Safely roll back this containment action?"))) return;
        try {
          await request(`/api/responses/${b.dataset.id}/rollback`, { method: "POST" });
          showToast("Response action rolled back safely.", "info");
          renderResponses(container);
        } catch (err) {
          showToast(err.message, "danger");
        }
      })
    );

    container.querySelectorAll(".restore-host-btn").forEach((b) =>
      b.addEventListener("click", async () => {
        try {
          await request(`/api/hosts/${b.dataset.id}/restore`, { method: "POST" });
          showToast("Host restored to normal connectivity.", "success");
          renderResponses(container);
        } catch (err) {
          showToast(err.message, "danger");
        }
      })
    );
  }

  /* 6. BLOCKED IPS */
  async function renderBlockedIPs(container) {
    const data = await request("/api/blocked-ips");
    const admin = isAdmin();

    container.innerHTML = `
      <div class="soc-card">
        <h6 class="fw-semibold mb-3">Blocked IP Registry</h6>
        <div class="table-responsive">
          <table class="table table-soc table-hover align-middle mb-0">
            <thead>
              <tr>
                <th>IP Address</th>
                <th>Mode</th>
                <th>Status</th>
                <th>Reason</th>
                <th>Blocked At</th>
                <th>Expires At</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              ${
                data.items.length
                  ? data.items
                      .map(
                        (b) => `
                  <tr>
                    <td class="code-mono fw-semibold">${escapeHtml(b.ip_address)}</td>
                    <td><span class="badge ${b.mode === "real" ? "badge-severity-Critical" : "badge-info-soft"}">${escapeHtml(b.mode.toUpperCase())}</span></td>
                    <td>${statusBadge(b.status)}</td>
                    <td class="small">${escapeHtml(b.reason)}</td>
                    <td class="small text-secondary">${formatDate(b.blocked_at)}</td>
                    <td class="small text-secondary">${formatDate(b.expires_at)}</td>
                    <td>
                      ${
                        admin && b.status === "active"
                          ? `<button class="btn btn-sm btn-outline-success py-0 px-2 unblock-ip-btn" data-id="${b.id}">Unblock</button>`
                          : `<span class="small text-secondary">—</span>`
                      }
                    </td>
                  </tr>`
                      )
                      .join("")
                  : `<tr><td colspan="7" class="empty-state">No blocked IPs in registry.</td></tr>`
              }
            </tbody>
          </table>
        </div>
      </div>
    `;

    container.querySelectorAll(".unblock-ip-btn").forEach((btn) =>
      btn.addEventListener("click", async () => {
        if (!(await confirmAction("Unblock IP", "Remove this IP from the active blocklist?"))) return;
        try {
          await request(`/api/blocked-ips/${btn.dataset.id}/unblock`, { method: "POST" });
          showToast("IP unblocked safely.", "success");
          renderBlockedIPs(container);
        } catch (err) {
          showToast(err.message, "danger");
        }
      })
    );
  }

  /* 7. NOTIFICATIONS */
  async function renderNotifications(container) {
    const data = await request("/api/notifications?per_page=30");
    const admin = isAdmin();

    container.innerHTML = `
      <div class="soc-card">
        <div class="d-flex justify-content-between align-items-center mb-3">
          <div>
            <h6 class="fw-semibold mb-0">Notification Dispatch History</h6>
            <small class="text-secondary">Telegram Bot API & Optional Gmail alerts</small>
          </div>
          ${admin ? `<button class="btn btn-sm btn-outline-info" id="sendTestNotifBtn"><i class="bi bi-send me-1"></i>Send Test Notification</button>` : ""}
        </div>
        <div class="table-responsive">
          <table class="table table-soc table-hover align-middle mb-0">
            <thead>
              <tr>
                <th>Timestamp</th>
                <th>Channel</th>
                <th>Event</th>
                <th>Severity</th>
                <th>Source IP</th>
                <th>Status</th>
                <th>Message</th>
              </tr>
            </thead>
            <tbody>
              ${
                data.items.length
                  ? data.items
                      .map(
                        (n) => `
                  <tr>
                    <td class="small text-secondary">${formatDate(n.created_at)}</td>
                    <td class="text-uppercase small fw-semibold">${escapeHtml(n.channel)}</td>
                    <td class="code-mono small">${escapeHtml(n.event_type)}</td>
                    <td>${n.severity ? severityBadge(n.severity) : "—"}</td>
                    <td class="code-mono small">${escapeHtml(n.source_ip || "—")}</td>
                    <td>${statusBadge(n.status)}</td>
                    <td class="small">${escapeHtml(n.message)}</td>
                  </tr>`
                      )
                      .join("")
                  : `<tr><td colspan="7" class="empty-state">No notifications dispatched yet.</td></tr>`
              }
            </tbody>
          </table>
        </div>
      </div>
    `;

    const testBtn = document.getElementById("sendTestNotifBtn");
    if (testBtn) {
      testBtn.addEventListener("click", async () => {
        try {
          await request("/api/notifications/test", { method: "POST" });
          showToast("Test notification dispatched.", "success");
          renderNotifications(container);
        } catch (err) {
          showToast(err.message, "danger");
        }
      });
    }
  }

  /* 8. AUDIT LOGS */
  let auditSearch = "";
  async function renderAuditLogs(container) {
    const params = new URLSearchParams({ per_page: 40, q: auditSearch });
    const data = await request(`/api/audit-logs?${params.toString()}`);

    container.innerHTML = `
      <div class="soc-card">
        <div class="d-flex justify-content-between align-items-center mb-3 flex-wrap gap-2">
          <div>
            <h6 class="fw-semibold mb-0">Immutable Security Audit Trail (Append-Only)</h6>
            <small class="text-secondary">Total entries: ${data.total}</small>
          </div>
          <div class="d-flex gap-2">
            <input type="text" id="auditSearchInput" class="form-control form-control-soc form-control-sm" value="${escapeHtml(auditSearch)}" placeholder="Filter actor, event, description..." />
            <button class="btn btn-sm btn-outline-primary" id="auditSearchBtn">Search</button>
          </div>
        </div>
        <div class="table-responsive">
          <table class="table table-soc table-hover align-middle mb-0">
            <thead>
              <tr>
                <th>Log ID</th>
                <th>Timestamp</th>
                <th>Actor</th>
                <th>Event Type</th>
                <th>Status</th>
                <th>Description</th>
              </tr>
            </thead>
            <tbody>
              ${
                data.items.length
                  ? data.items
                      .map(
                        (l) => `
                  <tr>
                    <td class="code-mono small">${escapeHtml(l.log_code)}</td>
                    <td class="small text-secondary">${formatDate(l.created_at)}</td>
                    <td class="small fw-semibold">${escapeHtml(l.actor_name)}</td>
                    <td class="code-mono small text-info">${escapeHtml(l.event_type)}</td>
                    <td>${statusBadge(l.action_status)}</td>
                    <td class="small">${escapeHtml(l.description)}</td>
                  </tr>`
                      )
                      .join("")
                  : `<tr><td colspan="6" class="empty-state">No audit logs found.</td></tr>`
              }
            </tbody>
          </table>
        </div>
      </div>
    `;

    document.getElementById("auditSearchBtn").addEventListener("click", () => {
      auditSearch = document.getElementById("auditSearchInput").value.trim();
      renderAuditLogs(container);
    });
  }

  /* 9. API INTEGRATIONS */
  async function renderIntegrations(container) {
    const data = await request("/api/integrations/status");
    const admin = isAdmin();
    const ai = data.ai_triage;
    const intake = data.ingestion;

    container.innerHTML = `
      <div class="soc-card">
        <div class="d-flex justify-content-between align-items-center mb-3">
          <div>
            <h6 class="fw-semibold mb-0">External API Integrations</h6>
            <small class="text-secondary">Credentials stay on the server in <code>backend/.env</code> and are never returned to the browser.</small>
          </div>
        </div>
        <div class="row g-3">
          ${data.integrations
            .map(
              (intg) => `
            <div class="col-md-6">
              <div class="p-3 rounded border border-secondary-subtle bg-dark bg-opacity-25 h-100 d-flex flex-column justify-content-between">
                <div>
                  <div class="d-flex justify-content-between align-items-center mb-2">
                    <h6 class="mb-0 fw-semibold">${escapeHtml(intg.name)}</h6>
                    <span class="badge ${intg.configured ? "badge-success-soft" : "badge-demo"}">${escapeHtml(intg.mode.toUpperCase())}</span>
                  </div>
                  <div class="small text-secondary mb-1">Status: <strong class="text-light">${escapeHtml(intg.status)}</strong></div>
                  <div class="small code-mono text-secondary text-truncate">${escapeHtml(intg.endpoint)}</div>
                </div>
                ${
                  admin
                    ? `<div class="mt-3"><button class="btn btn-sm btn-outline-info test-intg-btn" data-provider="${escapeHtml(intg.provider)}">Test Connection</button></div>`
                    : ""
                }
              </div>
            </div>`
            )
            .join("")}
        </div>
      </div>

      <div class="row g-3 mt-1">
        <div class="col-md-6">
          <div class="soc-card h-100">
            <div class="d-flex justify-content-between align-items-start gap-2">
              <div><h6 class="fw-semibold mb-1">${escapeHtml(ai.name)}</h6><small class="text-secondary">Advisory analysis on ${escapeHtml(ai.minimum_severity)}+ alerts · model ${escapeHtml(ai.model)}</small></div>
              <span class="badge ${ai.configured ? "badge-success-soft" : "badge-demo"}">${escapeHtml(ai.mode.toUpperCase())}</span>
            </div>
            <div class="small mt-2">${escapeHtml(ai.status)}</div>
            <div class="small text-secondary mt-1">Rules set severity; AI suggestions never execute response actions. Event details are sent to OpenAI when configured.</div>
            ${admin ? '<button class="btn btn-sm btn-outline-info test-intg-btn mt-3 align-self-start" data-provider="openai">Test OpenAI Connection</button>' : ""}
          </div>
        </div>
        <div class="col-md-6">
          <div class="soc-card h-100">
            <h6 class="fw-semibold mb-1">Production Intake</h6>
            <div class="small">HTTP API: <code>${escapeHtml(intake.http_enabled ? "ready (shared token configured)" : "disabled (configure token)")}</code></div>
            <div class="small mt-1">Syslog: <code>${escapeHtml(intake.syslog_bind_host)}:${intake.syslog_port} TCP/UDP</code></div>
            <div class="small text-secondary mt-1">Allowed senders: ${escapeHtml(intake.syslog_allowed_networks.join(", "))}</div>
            <div class="small text-secondary mt-1">Raw log retention: ${intake.log_retention_days} days</div>
            <div class="small mt-1">IP response: <strong>${intake.response_mode === "simulation" ? "automatic simulation" : intake.real_ip_block_auto_execution ? "live auto-block enabled" : "Admin approval required"}</strong></div>
            <div class="small text-secondary mt-2"><code>${escapeHtml(intake.syslog_receiver)}</code></div>
            <div class="small text-secondary mt-1"><code>${escapeHtml(intake.maintenance_worker)}</code></div>
          </div>
        </div>
      </div>

      ${
        admin
          ? `
        <div class="soc-card mt-3">
          <h6 class="fw-semibold mb-1">Configure Credentials (Write-Only → <code>backend/.env</code>)</h6>
          <p class="small text-secondary mb-3">
            Values are saved on the server in <code>backend/.env</code> and activated immediately. Existing values are never sent back (leave a field blank to keep its current value).
          </p>
          <form id="configureKeysForm" class="row g-3">
            <div class="col-md-4">
              <label class="form-label small text-secondary">AbuseIPDB API Key</label>
              <input type="password" id="cfgAbuseKey" class="form-control form-control-soc" placeholder="Enter new AbuseIPDB key" autocomplete="off" />
            </div>
            <div class="col-md-4">
              <label class="form-label small text-secondary">VirusTotal API Key</label>
              <input type="password" id="cfgVtKey" class="form-control form-control-soc" placeholder="Enter new VirusTotal key" autocomplete="off" />
            </div>
            <div class="col-md-4">
              <label class="form-label small text-secondary">AlienVault OTX API Key</label>
              <input type="password" id="cfgOtxKey" class="form-control form-control-soc" placeholder="Enter new OTX key" autocomplete="off" />
            </div>
            <div class="col-md-6">
              <label class="form-label small text-secondary">OpenAI API Key (optional)</label>
              <input type="password" id="cfgOpenAIKey" class="form-control form-control-soc" placeholder="Add when ready to enable AI triage" autocomplete="new-password" />
            </div>
            <div class="col-md-6">
              <label class="form-label small text-secondary">Machine Ingestion Token</label>
              <input type="password" id="cfgIngestToken" class="form-control form-control-soc" placeholder="Generate a long random secret" autocomplete="new-password" />
            </div>
            <div class="col-md-6">
              <label class="form-label small text-secondary">Telegram Bot Token</label>
              <input type="password" id="cfgTgToken" class="form-control form-control-soc" placeholder="123456:ABC-DEF..." autocomplete="off" />
            </div>
            <div class="col-md-6">
              <label class="form-label small text-secondary">Telegram Chat ID</label>
              <input type="text" id="cfgTgChat" class="form-control form-control-soc" placeholder="e.g. 987654321 or -100..." autocomplete="off" />
            </div>
            <div class="col-md-4">
              <label class="form-label small text-secondary">Gmail OAuth Token (Optional)</label>
              <input type="password" id="cfgGmailToken" class="form-control form-control-soc" placeholder="Optional Bearer token" autocomplete="off" />
            </div>
            <div class="col-md-4">
              <label class="form-label small text-secondary">Gmail Sender Email (Optional)</label>
              <input type="email" id="cfgGmailSender" class="form-control form-control-soc" placeholder="soc@example.com" autocomplete="off" />
            </div>
            <div class="col-md-4">
              <label class="form-label small text-secondary">Gmail Recipient Email (Optional)</label>
              <input type="email" id="cfgGmailRecipient" class="form-control form-control-soc" placeholder="admin@example.com" autocomplete="off" />
            </div>
            <div class="col-12">
              <button type="submit" id="saveApiKeysBtn" class="btn btn-primary btn-sm">
                <i class="bi bi-shield-check me-1"></i> Save Keys to backend/.env
              </button>
            </div>
          </form>
        </div>`
          : ""
      }
    `;

    container.querySelectorAll(".test-intg-btn").forEach((btn) =>
      btn.addEventListener("click", async () => {
        btn.disabled = true;
        try {
          const res = await request(`/api/integrations/test/${btn.dataset.provider}`, { method: "POST" });
          showToast(`${res.integration.name}: ${res.integration.status}`, "info");
          renderIntegrations(container);
        } catch (err) {
          showToast(err.message, "danger");
          btn.disabled = false;
        }
      })
    );

    const cfgForm = document.getElementById("configureKeysForm");
    if (cfgForm) {
      cfgForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        const btn = document.getElementById("saveApiKeysBtn");
        btn.disabled = true;
        try {
          const payload = {
            ABUSEIPDB_API_KEY: document.getElementById("cfgAbuseKey").value.trim(),
            VIRUSTOTAL_API_KEY: document.getElementById("cfgVtKey").value.trim(),
            OTX_API_KEY: document.getElementById("cfgOtxKey").value.trim(),
            OPENAI_API_KEY: document.getElementById("cfgOpenAIKey").value.trim(),
            INGEST_API_TOKEN: document.getElementById("cfgIngestToken").value.trim(),
            TELEGRAM_BOT_TOKEN: document.getElementById("cfgTgToken").value.trim(),
            TELEGRAM_CHAT_ID: document.getElementById("cfgTgChat").value.trim(),
            GMAIL_ACCESS_TOKEN: document.getElementById("cfgGmailToken").value.trim(),
            GMAIL_SENDER_EMAIL: document.getElementById("cfgGmailSender").value.trim(),
            GMAIL_RECIPIENT_EMAIL: document.getElementById("cfgGmailRecipient").value.trim(),
          };
          const res = await request("/api/integrations/configure", {
            method: "POST",
            body: JSON.stringify(payload),
          });
          showToast(res.message, "success");
          renderIntegrations(container);
        } catch (err) {
          showToast(err.message, "danger");
          btn.disabled = false;
        }
      });
    }
  }

  /* 10. RESPONSE POLICIES */
  async function renderPolicies(container) {
    const data = await request("/api/policies");
    const admin = isAdmin();

    container.innerHTML = `
      <div class="soc-card">
        <div class="d-flex justify-content-between align-items-center mb-3">
          <h6 class="fw-semibold mb-0">Automated Response Policies</h6>
          ${admin ? `<button class="btn btn-sm btn-primary" id="addPolicyBtn"><i class="bi bi-plus-lg me-1"></i>New Policy</button>` : ""}
        </div>
        <div class="table-responsive">
          <table class="table table-soc table-hover align-middle mb-0">
            <thead>
              <tr>
                <th>Policy Name</th>
                <th>Trigger Severity</th>
                <th>Action</th>
                <th>Require Approval</th>
                <th>Auto Execute</th>
                <th>Enabled</th>
              </tr>
            </thead>
            <tbody>
              ${data.items
                .map(
                  (p) => `
                <tr>
                  <td>
                    <div class="fw-semibold">${escapeHtml(p.name)}</div>
                    <small class="text-secondary">${escapeHtml(p.description || "")}</small>
                  </td>
                  <td>${severityBadge(p.severity_trigger)}</td>
                  <td class="code-mono small">${escapeHtml(p.action_type)}</td>
                  <td>${p.require_approval ? '<span class="badge badge-info-soft">Yes</span>' : '<span class="badge bg-secondary">No</span>'}</td>
                  <td>${p.auto_execute ? '<span class="badge badge-severity-High">Yes</span>' : '<span class="badge bg-secondary">No</span>'}</td>
                  <td>
                    <div class="form-check form-switch">
                      <input class="form-check-input toggle-policy-chk" type="checkbox" data-id="${p.id}" ${p.is_enabled ? "checked" : ""} ${admin ? "" : "disabled"} />
                    </div>
                  </td>
                </tr>`
                )
                .join("")}
            </tbody>
          </table>
        </div>
      </div>
    `;

    container.querySelectorAll(".toggle-policy-chk").forEach((chk) =>
      chk.addEventListener("change", async () => {
        try {
          await request(`/api/policies/${chk.dataset.id}`, {
            method: "PATCH",
            body: JSON.stringify({ is_enabled: chk.checked }),
          });
          showToast("Response policy updated.", "success");
        } catch (err) {
          chk.checked = !chk.checked;
          showToast(err.message, "danger");
        }
      })
    );

    const addBtn = document.getElementById("addPolicyBtn");
    if (addBtn) {
      addBtn.addEventListener("click", () => {
        showModal(
          "Create Response Policy",
          `
            <div class="mb-2"><label class="form-label small">Policy Name</label><input id="pName" class="form-control form-control-soc" required /></div>
            <div class="row g-2 mb-2">
              <div class="col-md-6"><label class="form-label small">Severity Trigger</label>
                <select id="pSev" class="form-select form-select-soc"><option>Critical</option><option>High</option><option>Medium</option><option>Low</option></select>
              </div>
              <div class="col-md-6"><label class="form-label small">Action Type</label>
                <select id="pAct" class="form-select form-select-soc"><option value="ip_block">ip_block</option><option value="host_isolation">host_isolation</option></select>
              </div>
            </div>
            <div class="mb-2"><label class="form-label small">Description</label><textarea id="pDesc" class="form-control form-control-soc" rows="2"></textarea></div>
            <div class="form-check"><input class="form-check-input" type="checkbox" id="pReqApp" checked /><label class="form-check-label small" for="pReqApp">Require Administrator Approval</label></div>
          `,
          `<button type="button" class="btn btn-secondary" data-bs-dismiss="modal">Cancel</button>
           <button type="button" class="btn btn-primary" id="savePolicyBtn">Create Policy</button>`
        );
        document.getElementById("savePolicyBtn").addEventListener("click", async () => {
          try {
            await request("/api/policies", {
              method: "POST",
              body: JSON.stringify({
                name: document.getElementById("pName").value.trim(),
                severity_trigger: document.getElementById("pSev").value,
                action_type: document.getElementById("pAct").value,
                description: document.getElementById("pDesc").value.trim(),
                require_approval: document.getElementById("pReqApp").checked,
              }),
            });
            hideModal();
            showToast("Policy created.", "success");
            renderPolicies(container);
          } catch (err) {
            showToast(err.message, "danger");
          }
        });
      });
    }
  }

  /* 11. USER MANAGEMENT (Admin) */
  async function renderUsers(container) {
    const data = await request("/api/users");
    container.innerHTML = `
      <div class="soc-card">
        <div class="d-flex justify-content-between align-items-center mb-3">
          <h6 class="fw-semibold mb-0">SOC User Management</h6>
          <button class="btn btn-sm btn-primary" id="addUserBtn"><i class="bi bi-person-plus me-1"></i>Add User</button>
        </div>
        <div class="table-responsive">
          <table class="table table-soc table-hover align-middle mb-0">
            <thead>
              <tr>
                <th>Username</th>
                <th>Full Name</th>
                <th>Email</th>
                <th>Role</th>
                <th>Status</th>
                <th>Last Login</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              ${data.items
                .map(
                  (u) => `
                <tr>
                  <td class="fw-semibold">${escapeHtml(u.username)}</td>
                  <td>${escapeHtml(u.full_name)}</td>
                  <td class="small">${escapeHtml(u.email)}</td>
                  <td><span class="badge ${u.role === "admin" ? "badge-severity-High" : "badge-info-soft"} text-uppercase">${escapeHtml(u.role)}</span></td>
                  <td>${u.is_active ? '<span class="badge badge-success-soft">Active</span>' : '<span class="badge badge-severity-Critical">Disabled</span>'}</td>
                  <td class="small text-secondary">${formatDate(u.last_login_at)}</td>
                  <td>
                    <button class="btn btn-sm btn-outline-secondary py-0 px-2 toggle-user-btn" data-id="${u.id}" data-active="${u.is_active}">
                      ${u.is_active ? "Disable" : "Enable"}
                    </button>
                  </td>
                </tr>`
                )
                .join("")}
            </tbody>
          </table>
        </div>
      </div>
    `;

    document.getElementById("addUserBtn").addEventListener("click", () => {
      showModal(
        "Create SOC User",
        `
          <div class="mb-2"><label class="form-label small">Username</label><input id="uName" class="form-control form-control-soc" required /></div>
          <div class="mb-2"><label class="form-label small">Full Name</label><input id="uFull" class="form-control form-control-soc" required /></div>
          <div class="mb-2"><label class="form-label small">Email</label><input type="email" id="uEmail" class="form-control form-control-soc" required /></div>
          <div class="mb-2"><label class="form-label small">Role</label>
            <select id="uRole" class="form-select form-select-soc"><option value="analyst">Security Analyst</option><option value="admin">Admin</option></select>
          </div>
          <div class="mb-2"><label class="form-label small">Password (min 8 chars)</label><input type="password" id="uPass" class="form-control form-control-soc" required minlength="8" /></div>
        `,
        `<button type="button" class="btn btn-secondary" data-bs-dismiss="modal">Cancel</button>
         <button type="button" class="btn btn-primary" id="saveUserBtn">Create User</button>`
      );

      document.getElementById("saveUserBtn").addEventListener("click", async () => {
        try {
          await request("/api/users", {
            method: "POST",
            body: JSON.stringify({
              username: document.getElementById("uName").value.trim(),
              full_name: document.getElementById("uFull").value.trim(),
              email: document.getElementById("uEmail").value.trim(),
              role: document.getElementById("uRole").value,
              password: document.getElementById("uPass").value,
            }),
          });
          hideModal();
          showToast("User created.", "success");
          renderUsers(container);
        } catch (err) {
          showToast(err.message, "danger");
        }
      });
    });

    container.querySelectorAll(".toggle-user-btn").forEach((btn) =>
      btn.addEventListener("click", async () => {
        try {
          const currentlyActive = btn.dataset.active === "true";
          await request(`/api/users/${btn.dataset.id}`, {
            method: "PATCH",
            body: JSON.stringify({ is_active: !currentlyActive }),
          });
          showToast("User status updated.", "info");
          renderUsers(container);
        } catch (err) {
          showToast(err.message, "danger");
        }
      })
    );
  }

  /* 12. SETTINGS */
  async function renderSettings(container) {
    const s = await request("/api/settings");
    const admin = isAdmin();
    const t = s.rule_thresholds;

    container.innerHTML = `
      <div class="row g-3">
        <div class="col-lg-7">
          <div class="soc-card h-100">
            <h6 class="fw-semibold mb-3">Rule Engine & Response Settings</h6>
            <div class="mb-3 p-3 rounded bg-dark border border-secondary-subtle small">
              <div><strong>Current Response Mode:</strong> <span class="badge badge-info-soft">${escapeHtml(s.response_mode.toUpperCase())}</span></div>
              <div class="text-secondary mt-1">Controlled safely by <code>RESPONSE_MODE</code> in <code>backend/.env</code>. Default is simulation.</div>
            </div>
            <form id="thresholdsForm" class="row g-2">
              <div class="col-6"><label class="form-label small">Failed Login Low Max</label><input type="number" id="tLow" class="form-control form-control-soc" value="${t.low_max}" ${admin ? "" : "disabled"} /></div>
              <div class="col-6"><label class="form-label small">Failed Login Medium Max</label><input type="number" id="tMed" class="form-control form-control-soc" value="${t.medium_max}" ${admin ? "" : "disabled"} /></div>
              <div class="col-6"><label class="form-label small">Failed Login High Max</label><input type="number" id="tHigh" class="form-control form-control-soc" value="${t.high_max}" ${admin ? "" : "disabled"} /></div>
              <div class="col-6"><label class="form-label small">Failed Login Critical Min</label><input type="number" id="tCrit" class="form-control form-control-soc" value="${t.critical_min}" ${admin ? "" : "disabled"} /></div>
              ${admin ? `<div class="col-12 mt-3"><button type="submit" class="btn btn-primary btn-sm">Update Rule Thresholds</button></div>` : ""}
            </form>
            ${
              admin
                ? `<hr class="border-secondary-subtle my-3" />
                   <button class="btn btn-sm btn-outline-info" id="seedDemoBtn"><i class="bi bi-database-add me-1"></i>Seed Initial Demo Dataset (if empty)</button>`
                : ""
            }
          </div>
        </div>
        <div class="col-lg-5">
          <div class="soc-card h-100">
            <h6 class="fw-semibold mb-3">Change Your Password</h6>
            <form id="changePwForm">
              <div class="mb-2"><label class="form-label small">Current Password</label><input type="password" id="curPw" class="form-control form-control-soc" required /></div>
              <div class="mb-3"><label class="form-label small">New Password (min 8 chars)</label><input type="password" id="newPw" class="form-control form-control-soc" required minlength="8" /></div>
              <button type="submit" class="btn btn-outline-warning btn-sm">Update Password</button>
            </form>
          </div>
        </div>
      </div>
    `;

    const tf = document.getElementById("thresholdsForm");
    if (tf && admin) {
      tf.addEventListener("submit", async (e) => {
        e.preventDefault();
        try {
          await request("/api/settings", {
            method: "PATCH",
            body: JSON.stringify({
              rule_thresholds: {
                low_max: Number(document.getElementById("tLow").value),
                medium_max: Number(document.getElementById("tMed").value),
                high_max: Number(document.getElementById("tHigh").value),
                critical_min: Number(document.getElementById("tCrit").value),
              },
            }),
          });
          showToast("Rule engine thresholds updated.", "success");
        } catch (err) {
          showToast(err.message, "danger");
        }
      });
    }

    const seedBtn = document.getElementById("seedDemoBtn");
    if (seedBtn) {
      seedBtn.addEventListener("click", async () => {
        try {
          const res = await request("/api/demo/seed", { method: "POST" });
          showToast(res.seeded ? `Seeded ${res.alerts} demo alerts.` : res.reason, "info");
        } catch (err) {
          showToast(err.message, "danger");
        }
      });
    }

    document.getElementById("changePwForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        await request("/api/auth/change-password", {
          method: "POST",
          body: JSON.stringify({
            current_password: document.getElementById("curPw").value,
            new_password: document.getElementById("newPw").value,
          }),
        });
        e.target.reset();
        showToast("Password updated successfully.", "success");
      } catch (err) {
        showToast(err.message, "danger");
      }
    });
  }

  return {
    renderOverview,
    renderAlerts,
    renderLogs,
    renderIncidents,
    renderThreatIntel,
    renderResponses,
    renderBlockedIPs,
    renderNotifications,
    renderAuditLogs,
    renderIntegrations,
    renderPolicies,
    renderUsers,
    renderSettings,
  };
})();
