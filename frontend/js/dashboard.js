/* Main Dashboard Router, Session Bootstrap, and Topbar Actions */

document.addEventListener("DOMContentLoaded", async () => {
  if (!AIRS_API.getToken()) {
    window.location.href = "/login.html";
    return;
  }

  let currentPage = "overview";
  const pageContainer = document.getElementById("pageContainer");
  const loadingEl = document.getElementById("globalLoading");

  const PAGE_META = {
    overview: ["SOC Overview", "Real-time threat telemetry, charts, and incident posture", AIRS_MODULES.renderOverview],
    alerts: ["Alert Management", "Ingest, search, validate, and inspect security alerts", AIRS_MODULES.renderAlerts],
    logs: ["Log Explorer", "Search raw events received from HTTP integrations and syslog", AIRS_MODULES.renderLogs],
    incidents: ["Incident Management", "Investigate High and Critical automated escalations", AIRS_MODULES.renderIncidents],
    "threat-intel": ["Threat Intelligence", "Analyze IP addresses and URLs via AbuseIPDB, VirusTotal, and OTX", AIRS_MODULES.renderThreatIntel],
    responses: ["Response Management", "Approve, execute, and roll back containment actions", AIRS_MODULES.renderResponses],
    "blocked-ips": ["Blocked IPs", "Active and historical simulated/real IP firewall blocks", AIRS_MODULES.renderBlockedIPs],
    notifications: ["Notifications", "Telegram Bot API and optional Gmail alert dispatches", AIRS_MODULES.renderNotifications],
    "audit-logs": ["Audit Logs", "Append-only chronological record of all SOC events", AIRS_MODULES.renderAuditLogs],
    integrations: ["API Integrations", "Status and connectivity checks for external intelligence services", AIRS_MODULES.renderIntegrations],
    policies: ["Response Policies", "Configurable automation triggers and approval requirements", AIRS_MODULES.renderPolicies],
    users: ["User Management", "Manage SOC Administrators and Security Analysts", AIRS_MODULES.renderUsers],
    settings: ["Settings", "Rule thresholds, response mode visibility, and account security", AIRS_MODULES.renderSettings],
  };

  async function initSession() {
    try {
      const me = await AIRS_API.request("/api/auth/me");
      const user = me.user;
      AIRS_API.setSession(AIRS_API.getToken(), user);
      document.getElementById("currentUsername").textContent = user.username;
      document.getElementById("currentUserRole").textContent = user.role;
      if (user.role !== "admin") {
        document.querySelectorAll(".admin-only").forEach((el) => el.classList.add("d-none"));
      }
    } catch {
      AIRS_API.clearSession();
      window.location.href = "/login.html";
    }
  }

  async function navigate(page) {
    if (!PAGE_META[page]) page = "overview";
    currentPage = page;

    document.querySelectorAll("#sidebarNav .airs-nav-link[data-page]").forEach((link) => {
      link.classList.toggle("active", link.dataset.page === page);
    });

    const [title, subtitle, renderer] = PAGE_META[page];
    document.getElementById("pageTitle").textContent = title;
    document.getElementById("pageSubtitle").textContent = subtitle;

    loadingEl.classList.remove("d-none");
    pageContainer.innerHTML = "";
    try {
      await renderer(pageContainer);
    } catch (err) {
      pageContainer.innerHTML = `<div class="alert alert-danger">${AIRS_API.escapeHtml(err.message)}</div>`;
    } finally {
      loadingEl.classList.add("d-none");
    }

    document.getElementById("sidebar").classList.remove("open");
  }

  document.querySelectorAll("#sidebarNav .airs-nav-link[data-page]").forEach((link) => {
    link.addEventListener("click", (e) => {
      e.preventDefault();
      navigate(link.dataset.page);
    });
  });

  document.getElementById("mobileMenuBtn").addEventListener("click", () => {
    document.getElementById("sidebar").classList.toggle("open");
  });

  document.getElementById("refreshPageBtn").addEventListener("click", () => navigate(currentPage));

  document.getElementById("quickDemoAlertBtn").addEventListener("click", async () => {
    const btn = document.getElementById("quickDemoAlertBtn");
    btn.disabled = true;
    try {
      const res = await AIRS_API.request("/api/alerts/demo", { method: "POST", body: JSON.stringify({}) });
      const incMsg = res.incident ? ` -> Incident ${res.incident.incident_code}` : "";
      AIRS_API.showToast(`Demo Alert ${res.alert.alert_code} (${res.alert.severity})${incMsg}`, "success");
      navigate(currentPage);
    } catch (err) {
      AIRS_API.showToast(err.message, "danger");
    } finally {
      btn.disabled = false;
    }
  });

  document.getElementById("logoutNavBtn").addEventListener("click", async () => {
    try {
      await AIRS_API.request("/api/auth/logout", { method: "POST" });
    } catch {
      // Ignore network error on logout
    } finally {
      AIRS_API.clearSession();
      window.location.href = "/login.html";
    }
  });

  await initSession();
  await navigate("overview");
});
