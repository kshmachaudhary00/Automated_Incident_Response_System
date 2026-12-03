/* Login and one-time initial administrator setup controller */

document.addEventListener("DOMContentLoaded", async () => {
  if (AIRS_API.getToken()) {
    window.location.href = "/index.html";
    return;
  }

  const loginForm = document.getElementById("loginForm");
  const setupForm = document.getElementById("setupForm");
  const authAlert = document.getElementById("authAlert");

  function showAuthAlert(msg, type = "danger") {
    authAlert.className = `alert alert-${type} py-2 small`;
    authAlert.textContent = msg;
    authAlert.classList.remove("d-none");
  }

  try {
    const status = await AIRS_API.request("/api/auth/setup-status");
    if (status.needs_setup) {
      loginForm.classList.add("d-none");
      setupForm.classList.remove("d-none");
    }
  } catch (err) {
    showAuthAlert(`Unable to connect to AIRS backend: ${err.message}`, "warning");
  }

  loginForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const btn = document.getElementById("loginSubmitBtn");
    btn.disabled = true;
    authAlert.classList.add("d-none");

    try {
      const username = document.getElementById("loginUsername").value.trim();
      const password = document.getElementById("loginPassword").value;
      const res = await AIRS_API.request("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({ username, password }),
      });
      AIRS_API.setSession(res.token, res.user);
      window.location.href = "/index.html";
    } catch (err) {
      showAuthAlert(err.message || "Authentication failed.", "danger");
    } finally {
      btn.disabled = false;
    }
  });

  setupForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const btn = document.getElementById("setupSubmitBtn");
    btn.disabled = true;
    authAlert.classList.add("d-none");

    try {
      const payload = {
        username: document.getElementById("setupUsername").value.trim(),
        email: document.getElementById("setupEmail").value.trim(),
        full_name: document.getElementById("setupFullName").value.trim(),
        password: document.getElementById("setupPassword").value,
      };
      const res = await AIRS_API.request("/api/auth/setup", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      AIRS_API.setSession(res.token, res.user);
      window.location.href = "/index.html";
    } catch (err) {
      showAuthAlert(err.message || "Setup failed.", "danger");
    } finally {
      btn.disabled = false;
    }
  });
});
