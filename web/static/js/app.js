(function () {
  function getCookie(name) {
    const parts = ("; " + document.cookie).split("; " + name + "=");
    if (parts.length === 2) return decodeURIComponent(parts.pop().split(";").shift());
    return "";
  }

  // Attach CSRF header to every HTMX request
  document.addEventListener("htmx:configRequest", function (evt) {
    const token = getCookie("ms_csrf");
    if (token) {
      evt.detail.headers["X-CSRF-Token"] = token;
    }
  });

  // Mobile sidebar toggle
  window.msToggleSidebar = function () {
    const el = document.getElementById("ms-sidebar");
    if (el) el.classList.toggle("hidden");
  };

  // Copy helper
  window.msCopyText = function (text, btn) {
    if (!navigator.clipboard) return;
    navigator.clipboard.writeText(text).then(function () {
      if (!btn) return;
      const prev = btn.textContent;
      btn.textContent = "Copied";
      setTimeout(function () { btn.textContent = prev; }, 1500);
    });
  };

  // Initialize Chart.js canvases marked with data-chart
  window.msInitCharts = function () {
    if (typeof Chart === "undefined") return;
    document.querySelectorAll("canvas[data-chart]").forEach(function (canvas) {
      if (canvas._msChart) {
        canvas._msChart.destroy();
      }
      try {
        const cfg = JSON.parse(canvas.getAttribute("data-chart"));
        canvas._msChart = new Chart(canvas.getContext("2d"), cfg);
      } catch (e) {
        console.error("chart parse error", e);
      }
    });
  };

  document.addEventListener("DOMContentLoaded", window.msInitCharts);
  document.addEventListener("htmx:afterSwap", window.msInitCharts);
})();
