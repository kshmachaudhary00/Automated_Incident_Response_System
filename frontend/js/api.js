/* Centralized API client, auth token storage, toasts, and confirmation helpers */

const AIRS_API = (() => {
  const TOKEN_KEY = "airs_jwt_token";
  const USER_KEY = "airs_user_profile";

  function getToken() {
    return localStorage.getItem(TOKEN_KEY);
  }

  function setSession(token, user) {
    localStorage.setItem(TOKEN_KEY, token);
    localStorage.setItem(USER_KEY, JSON.stringify(user));
  }

  function clearSession() {
    localStorage.removeItem(TOKEN_KEY);
    localStorage.removeItem(USER_KEY);
  }

  function getUser() {
    try {
      const raw = localStorage.getItem(USER_KEY);
      return raw ? JSON.parse(raw) : null;
    } catch {
      return null;
    }
  }

  async function request(path, options = {}) {
    const headers = Object.assign(
      { "Content-Type": "application/json" },
      options.headers || {}
    );
    const token = getToken();
    if (token) {
      headers["Authorization"] = `Bearer ${token}`;
    }

    const response = await fetch(path, {
      ...options,
      headers,
    });

    const contentType = response.headers.get("content-type") || "";
    const data = contentType.includes("application/json")
      ? await response.json()
      : await response.text();

    if (response.status === 401 && !path.includes("/api/auth/login")) {
      clearSession();
      window.location.href = "/login.html";
      throw new Error("Session expired. Redirecting to login.");
    }

    if (!response.ok) {
      const msg = (data && data.error) || (data && data.details && data.details.join("; ")) || `HTTP ${response.status}`;
      const err = new Error(msg);
      err.status = response.status;
      err.data = data;
      throw err;
    }

    return data;
  }

  function showToast(message, type = "info") {
    const container = document.getElementById("toastContainer");
    if (!container) return;
    const bgMap = {
      success: "text-bg-success",
      danger: "text-bg-danger",
      warning: "text-bg-warning",
      info: "text-bg-primary",
    };
    const toastEl = document.createElement("div");
    toastEl.className = `toast align-items-center ${bgMap[type] || "text-bg-primary"} border-0`;
    toastEl.setAttribute("role", "alert");
    toastEl.innerHTML = `
      <div class="d-flex">
        <div class="toast-body">${escapeHtml(message)}</div>
        <button type="button" class="btn-close btn-close-white me-2 m-auto" data-bs-dismiss="toast"></button>
      </div>
    `;
    container.appendChild(toastEl);
    const toast = new bootstrap.Toast(toastEl, { delay: 4000 });
    toast.show();
    toastEl.addEventListener("hidden.bs.toast", () => toastEl.remove());
  }

  function escapeHtml(str) {
    if (str === null || str === undefined) return "";
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#039;");
  }

  function formatDate(iso) {
    if (!iso) return "—";
    try {
      return new Date(iso).toLocaleString();
    } catch {
      return iso;
    }
  }

  function severityBadge(severity) {
    const safe = escapeHtml(severity || "Low");
    return `<span class="badge badge-severity-${safe}">${safe}</span>`;
  }

  function confirmAction(title, message) {
    return new Promise((resolve) => {
      const modalEl = document.getElementById("confirmModal");
      document.getElementById("confirmModalTitle").textContent = title;
      document.getElementById("confirmModalMessage").textContent = message;
      const okBtn = document.getElementById("confirmModalOkBtn");
      const modal = bootstrap.Modal.getOrCreateInstance(modalEl);

      let confirmed = false;
      const onOk = () => {
        confirmed = true;
        modal.hide();
      };
      const onHidden = () => {
        okBtn.removeEventListener("click", onOk);
        modalEl.removeEventListener("hidden.bs.modal", onHidden);
        resolve(confirmed);
      };

      okBtn.addEventListener("click", onOk);
      modalEl.addEventListener("hidden.bs.modal", onHidden);
      modal.show();
    });
  }

  return {
    getToken,
    setSession,
    clearSession,
    getUser,
    request,
    showToast,
    escapeHtml,
    formatDate,
    severityBadge,
    confirmAction,
  };
})();
