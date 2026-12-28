// Attach X-CSRF-Token automatically on same-origin mutating fetch requests
(() => {
  const origFetch = window.fetch;
  window.fetch = (input, init = {}) => {
    const method = (init.method || "GET").toUpperCase();
    if (["POST", "PUT", "PATCH", "DELETE"].includes(method)) {
      const meta = document.querySelector('meta[name="csrf-token"]');
      if (meta) {
        init.headers = Object.assign({}, init.headers || {}, {
          "X-CSRF-Token": meta.getAttribute("content"),
        });
      }
    }
    return origFetch(input, init);
  };
})();

function showToast(message, duration = 3000) {
  const container = document.getElementById("toast-container");
  if (!container) return;
  const el = document.createElement("div");
  el.className = "toast";
  el.textContent = message;
  container.appendChild(el);
  setTimeout(() => el.remove(), duration);
}

function applyTheme(theme) {
  document.documentElement.setAttribute("data-theme", theme);
  sessionStorage.setItem("sharepad_theme", theme);
  const btn = document.getElementById("theme-toggle");
  if (btn) btn.textContent = theme === "dark" ? "☀️ Light" : "🌙 Dark";
}

document.addEventListener("DOMContentLoaded", () => {
  const saved = sessionStorage.getItem("sharepad_theme") || document.documentElement.getAttribute("data-theme") || "dark";
  applyTheme(saved);

  const themeBtn = document.getElementById("theme-toggle");
  if (themeBtn) {
    themeBtn.addEventListener("click", async () => {
      const current = document.documentElement.getAttribute("data-theme") || "dark";
      const next = current === "dark" ? "light" : "dark";
      applyTheme(next);
      try {
        await fetch("/api/auth/settings", {
          method: "PUT",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ theme: next }),
        });
      } catch (_) {}
    });
  }

  const logoutBtn = document.getElementById("logout-btn");
  if (logoutBtn) {
    logoutBtn.addEventListener("click", async () => {
      await fetch("/api/auth/logout", { method: "POST" });
      window.location.href = "/";
    });
  }
});
