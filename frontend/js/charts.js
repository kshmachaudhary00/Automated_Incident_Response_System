/* Chart.js dark SOC dashboard visualizations */

const AIRS_CHARTS = (() => {
  const instances = {};

  function destroyChart(id) {
    if (instances[id]) {
      instances[id].destroy();
      delete instances[id];
    }
  }

  function commonOptions() {
    return {
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: {
          labels: {
            color: "#cbd5e1",
            boxWidth: 12,
          },
        },
      },
    };
  }

  function renderSeverityChart(canvasId, dataMap) {
    destroyChart(canvasId);
    const ctx = document.getElementById(canvasId);
    if (!ctx) return;

    instances[canvasId] = new Chart(ctx, {
      type: "doughnut",
      data: {
        labels: ["Critical", "High", "Medium", "Low"],
        datasets: [
          {
            data: [
              dataMap.Critical || 0,
              dataMap.High || 0,
              dataMap.Medium || 0,
              dataMap.Low || 0,
            ],
            backgroundColor: ["#ef4444", "#f97316", "#eab308", "#22c55e"],
            borderColor: "#0b1324",
            borderWidth: 2,
          },
        ],
      },
      options: {
        ...commonOptions(),
        cutout: "64%",
      },
    });
  }

  function renderAlertsOverTimeChart(canvasId, series) {
    destroyChart(canvasId);
    const ctx = document.getElementById(canvasId);
    if (!ctx) return;

    instances[canvasId] = new Chart(ctx, {
      type: "line",
      data: {
        labels: series.labels || [],
        datasets: [
          {
            label: "Alerts",
            data: series.counts || [],
            borderColor: "#38bdf8",
            backgroundColor: "rgba(56, 189, 248, 0.16)",
            fill: true,
            tension: 0.35,
            pointBackgroundColor: "#2f81f7",
          },
        ],
      },
      options: {
        ...commonOptions(),
        scales: {
          x: {
            ticks: { color: "#94a3b8" },
            grid: { color: "rgba(148, 163, 184, 0.08)" },
          },
          y: {
            beginAtZero: true,
            ticks: { color: "#94a3b8", precision: 0 },
            grid: { color: "rgba(148, 163, 184, 0.08)" },
          },
        },
      },
    });
  }

  function renderIncidentStatusChart(canvasId, statusMap) {
    destroyChart(canvasId);
    const ctx = document.getElementById(canvasId);
    if (!ctx) return;

    const labels = Object.keys(statusMap || {});
    const counts = labels.map((k) => statusMap[k]);
    instances[canvasId] = new Chart(ctx, {
      type: "bar",
      data: {
        labels: labels.length ? labels : ["No Incidents"],
        datasets: [
          {
            label: "Incidents",
            data: counts.length ? counts : [0],
            backgroundColor: "#2f81f7",
            borderRadius: 6,
          },
        ],
      },
      options: {
        ...commonOptions(),
        scales: {
          x: {
            ticks: { color: "#94a3b8" },
            grid: { display: false },
          },
          y: {
            beginAtZero: true,
            ticks: { color: "#94a3b8", precision: 0 },
            grid: { color: "rgba(148, 163, 184, 0.08)" },
          },
        },
      },
    });
  }

  function renderResponseActionChart(canvasId, actionMap) {
    destroyChart(canvasId);
    const ctx = document.getElementById(canvasId);
    if (!ctx) return;

    const labels = Object.keys(actionMap || {});
    const counts = labels.map((k) => actionMap[k]);
    const colorMap = {
      Successful: "#22c55e",
      Pending: "#eab308",
      Approved: "#38bdf8",
      Failed: "#ef4444",
      Rejected: "#f97316",
      "Rolled Back": "#a855f7",
    };

    instances[canvasId] = new Chart(ctx, {
      type: "bar",
      data: {
        labels: labels.length ? labels : ["No Actions"],
        datasets: [
          {
            label: "Actions",
            data: counts.length ? counts : [0],
            backgroundColor: labels.length
              ? labels.map((l) => colorMap[l] || "#2f81f7")
              : ["#334155"],
            borderRadius: 6,
          },
        ],
      },
      options: {
        ...commonOptions(),
        scales: {
          x: {
            ticks: { color: "#94a3b8" },
            grid: { display: false },
          },
          y: {
            beginAtZero: true,
            ticks: { color: "#94a3b8", precision: 0 },
            grid: { color: "rgba(148, 163, 184, 0.08)" },
          },
        },
      },
    });
  }

  return {
    renderSeverityChart,
    renderAlertsOverTimeChart,
    renderIncidentStatusChart,
    renderResponseActionChart,
  };
})();
