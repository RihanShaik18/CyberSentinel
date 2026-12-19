/**
 * CyberSentinel — Frontend SOC Application
 * Connects to FastAPI backend endpoints via fetch / XHR (for live upload progress).
 * Escapes all dynamic/user-supplied content before DOM insertion.
 */

(() => {
  "use strict";

  const state = {
    currentView: "dashboard",
    threshold: 40,
    charts: {},
    selectedFile: null,
    eventsQuery: {
      search: "",
      severity: "all",
      status: "all",
      source: "all",
      label_state: "all",
      anomalies_only: false,
      sort_by: "timestamp",
      sort_dir: "desc",
      limit: 50,
      offset: 0,
    },
    eventsFiltered: 0,
    eventsTotal: 0,
    isBusy: false,
    searchTimer: null,
  };

  // =========================================================================
  // Security & Formatting Helpers
  // =========================================================================
  function escapeHtml(value) {
    if (value === null || value === undefined) return "";
    return String(value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatNumber(n) {
    const num = Number(n ?? 0);
    return Number.isFinite(num) ? num.toLocaleString() : "0";
  }

  function formatTimestamp(ts) {
    if (!ts) return "—";
    const d = new Date(ts);
    if (Number.isNaN(d.getTime())) return String(ts);
    const pad = (x) => String(x).padStart(2, "0");
    return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())} UTC`;
  }

  function severityClass(sev) {
    const s = String(sev || "Low").toLowerCase();
    if (s === "critical") return "critical";
    if (s === "high") return "high";
    if (s === "medium") return "medium";
    return "low";
  }

  function severityColor(scoreOrSev) {
    if (typeof scoreOrSev === "number") {
      if (scoreOrSev >= 75) return "#ef4444";
      if (scoreOrSev >= 50) return "#f97316";
      if (scoreOrSev >= 25) return "#f59e0b";
      return "#10b981";
    }
    const s = severityClass(scoreOrSev);
    return s === "critical" ? "#ef4444" : s === "high" ? "#f97316" : s === "medium" ? "#f59e0b" : "#10b981";
  }

  function prettyScenario(s) {
    return String(s || "untagged").replace(/_/g, " ");
  }

  function $(id) {
    return document.getElementById(id);
  }

  function showToast(message, type = "info", duration = 4200) {
    const container = $("toastContainer");
    if (!container) return;
    const toast = document.createElement("div");
    toast.className = `toast ${type}`;
    const dot = document.createElement("span");
    dot.className = "toast-dot";
    const msg = document.createElement("div");
    msg.textContent = message;
    toast.appendChild(dot);
    toast.appendChild(msg);
    container.appendChild(toast);
    setTimeout(() => {
      toast.style.opacity = "0";
      toast.style.transform = "translateX(20px)";
      toast.style.transition = "all 0.22s ease";
      setTimeout(() => toast.remove(), 240);
    }, duration);
  }

  async function apiFetch(url, options = {}) {
    const resp = await fetch(url, {
      headers: { "Accept": "application/json", ...(options.headers || {}) },
      ...options,
    });
    let data = null;
    try {
      data = await resp.json();
    } catch {
      data = null;
    }
    if (!resp.ok) {
      const detail = (data && (data.detail || data.message)) || `Request failed (HTTP ${resp.status})`;
      throw new Error(detail);
    }
    return data;
  }

  // =========================================================================
  // Navigation & Responsive Sidebar
  // =========================================================================
  function switchView(viewName) {
    state.currentView = viewName;
    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.view === viewName);
    });
    document.querySelectorAll(".view").forEach((sec) => {
      sec.classList.toggle("active", sec.id === `view-${viewName}`);
    });
    closeSidebar();

    if (viewName === "dashboard") {
      loadOverview();
      loadDashboardPreview();
    } else if (viewName === "events") {
      loadEventsTable();
    } else if (viewName === "evaluation") {
      loadEvaluation();
    }
  }

  function openSidebar() {
    $("sidebar").classList.add("open");
    $("sidebarBackdrop").classList.add("show");
  }
  function closeSidebar() {
    $("sidebar").classList.remove("open");
    $("sidebarBackdrop").classList.remove("show");
  }

  // =========================================================================
  // Health Check
  // =========================================================================
  async function loadHealth() {
    try {
      const data = await apiFetch("/api/health");
      state.threshold = data.anomaly_threshold ?? 40;
      const online = data.status === "online";

      $("sidebarStatusCard").classList.toggle("offline", !online);
      $("sidebarStatusDot").classList.toggle("offline", !online);
      $("sidebarStatusTitle").textContent = online ? "System Online" : "System Degraded";
      $("sidebarStatusSub").textContent = `${formatNumber(data.event_count)} events · SQLite OK`;

      $("headerOnlinePill").classList.toggle("offline", !online);
      $("headerPulseDot").classList.toggle("offline", !online);
      $("headerOnlineText").textContent = online ? "System Online" : "Degraded";
      $("navEventsBadge").textContent = formatNumber(data.event_count);
      $("heroThresholdVal").textContent = `≥ ${state.threshold} / 100`;
    } catch {
      $("sidebarStatusCard").classList.add("offline");
      $("sidebarStatusDot").classList.add("offline");
      $("sidebarStatusTitle").textContent = "API Offline";
      $("sidebarStatusSub").textContent = "Cannot reach backend";
      $("headerOnlinePill").classList.add("offline");
      $("headerPulseDot").classList.add("offline");
      $("headerOnlineText").textContent = "Offline";
    }
  }

  // =========================================================================
  // Charts (Chart.js 4 with clean HTML5 Canvas fallback if offline)
  // =========================================================================
  function destroyChart(key) {
    if (state.charts[key] && typeof state.charts[key].destroy === "function") {
      state.charts[key].destroy();
    }
    delete state.charts[key];
  }

  function prepCanvas(canvas) {
    const parent = canvas.parentElement;
    const width = Math.max(240, parent.clientWidth || 320);
    const height = Math.max(160, parent.clientHeight || 220);
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = width * dpr;
    canvas.height = height * dpr;
    const ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, width, height);
    return { ctx, width, height };
  }

  function drawEmptyCanvas(canvas, msg) {
    const { ctx, width, height } = prepCanvas(canvas);
    ctx.fillStyle = "#64748b";
    ctx.font = "500 13px Inter, sans-serif";
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.fillText(msg, width / 2, height / 2);
  }

  function renderTimelineChart(timeline) {
    const canvas = $("timelineChart");
    if (!canvas) return;
    destroyChart("timeline");

    if (!timeline || timeline.length === 0) {
      drawEmptyCanvas(canvas, "No timeline data yet — generate or upload logs");
      return;
    }

    const labels = timeline.map((p) => p.label);
    const totals = timeline.map((p) => p.total);
    const anomalies = timeline.map((p) => p.anomalies);
    const failed = timeline.map((p) => p.failed);

    if (window.Chart) {
      state.charts.timeline = new window.Chart(canvas, {
        type: "line",
        data: {
          labels,
          datasets: [
            {
              label: "Total Logins",
              data: totals,
              borderColor: "#38bdf8",
              backgroundColor: "rgba(56, 189, 248, 0.14)",
              borderWidth: 2.2,
              tension: 0.35,
              fill: true,
              pointRadius: 2.5,
              pointHoverRadius: 5,
            },
            {
              label: "Anomalies",
              data: anomalies,
              borderColor: "#a855f7",
              backgroundColor: "rgba(168, 85, 247, 0.12)",
              borderWidth: 2.2,
              tension: 0.35,
              fill: true,
              pointRadius: 2.5,
            },
            {
              label: "Failed Attempts",
              data: failed,
              borderColor: "#f97316",
              borderDash: [5, 4],
              borderWidth: 1.8,
              tension: 0.35,
              fill: false,
              pointRadius: 2,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          interaction: { mode: "index", intersect: false },
          plugins: {
            legend: { labels: { color: "#cbd5e1", boxWidth: 10, font: { size: 11 } } },
            tooltip: { backgroundColor: "rgba(7,14,34,0.95)", borderColor: "rgba(56,189,248,0.35)", borderWidth: 1 },
          },
          scales: {
            x: { ticks: { color: "#64748b", maxRotation: 30, font: { size: 10 } }, grid: { color: "rgba(148,163,184,0.08)" } },
            y: { beginAtZero: true, ticks: { color: "#64748b", precision: 0, font: { size: 10 } }, grid: { color: "rgba(148,163,184,0.08)" } },
          },
        },
      });
      return;
    }

    // Offline Canvas fallback line chart
    const { ctx, width, height } = prepCanvas(canvas);
    const pad = { l: 38, r: 16, t: 18, b: 36 };
    const cw = width - pad.l - pad.r;
    const ch = height - pad.t - pad.b;
    const maxVal = Math.max(1, ...totals, ...anomalies, ...failed);
    ctx.strokeStyle = "rgba(148,163,184,0.14)";
    for (let i = 0; i <= 4; i++) {
      const y = pad.t + (ch / 4) * i;
      ctx.beginPath(); ctx.moveTo(pad.l, y); ctx.lineTo(width - pad.r, y); ctx.stroke();
      ctx.fillStyle = "#64748b"; ctx.font = "10px monospace"; ctx.textAlign = "right";
      ctx.fillText(Math.round(maxVal * (1 - i / 4)), pad.l - 6, y + 3);
    }
    const drawSeries = (vals, color) => {
      ctx.strokeStyle = color; ctx.lineWidth = 2; ctx.beginPath();
      vals.forEach((v, i) => {
        const x = pad.l + (vals.length > 1 ? (i / (vals.length - 1)) * cw : cw / 2);
        const y = pad.t + ch - (v / maxVal) * ch;
        if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
      });
      ctx.stroke();
    };
    drawSeries(totals, "#38bdf8");
    drawSeries(anomalies, "#a855f7");
    drawSeries(failed, "#f97316");
  }

  function renderRiskChart(histogram) {
    const canvas = $("riskChart");
    if (!canvas) return;
    destroyChart("risk");

    const hasData = histogram && histogram.some((b) => b.count > 0);
    if (!hasData) {
      drawEmptyCanvas(canvas, "No risk score distribution yet");
      return;
    }

    const labels = histogram.map((b) => b.range);
    const counts = histogram.map((b) => b.count);
    const colors = ["#10b981", "#22d3ee", "#f59e0b", "#f97316", "#ef4444"];

    if (window.Chart) {
      state.charts.risk = new window.Chart(canvas, {
        type: "bar",
        data: {
          labels,
          datasets: [{
            label: "Login Events",
            data: counts,
            backgroundColor: colors.map((c) => `${c}cc`),
            borderColor: colors,
            borderWidth: 1.5,
            borderRadius: 8,
            maxBarThickness: 56,
          }],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          plugins: {
            legend: { display: false },
            tooltip: { backgroundColor: "rgba(7,14,34,0.95)", borderColor: "rgba(139,92,246,0.35)", borderWidth: 1 },
          },
          scales: {
            x: { ticks: { color: "#cbd5e1", font: { size: 11 } }, grid: { display: false } },
            y: { beginAtZero: true, ticks: { color: "#64748b", precision: 0, font: { size: 10 } }, grid: { color: "rgba(148,163,184,0.08)" } },
          },
        },
      });
      return;
    }

    // Offline fallback bar chart
    const { ctx, width, height } = prepCanvas(canvas);
    const pad = { l: 38, r: 16, t: 18, b: 30 };
    const cw = width - pad.l - pad.r;
    const ch = height - pad.t - pad.b;
    const maxVal = Math.max(1, ...counts);
    const bw = (cw / counts.length) * 0.62;
    counts.forEach((v, i) => {
      const x = pad.l + (cw / counts.length) * i + (cw / counts.length - bw) / 2;
      const bh = (v / maxVal) * ch;
      const y = pad.t + ch - bh;
      ctx.fillStyle = colors[i];
      ctx.fillRect(x, y, bw, bh);
      ctx.fillStyle = "#cbd5e1"; ctx.font = "11px monospace"; ctx.textAlign = "center";
      ctx.fillText(labels[i], x + bw / 2, height - 10);
      ctx.fillText(String(v), x + bw / 2, y - 5);
    });
  }

  function renderStatusChart(breakdown) {
    const canvas = $("statusChart");
    const legend = $("statusLegend");
    if (!canvas) return;
    destroyChart("status");

    const ok = Number(breakdown?.success || 0);
    const fail = Number(breakdown?.failed || 0);
    const total = ok + fail;

    if (legend) {
      legend.innerHTML = total === 0
        ? `<span class="cell-sub">No events</span>`
        : `
          <span class="legend-item"><span class="legend-dot" style="background:#14b8a6"></span>Success: <strong class="mono">${formatNumber(ok)}</strong> (${Math.round((ok / total) * 100)}%)</span>
          <span class="legend-item"><span class="legend-dot" style="background:#ef4444"></span>Failed: <strong class="mono">${formatNumber(fail)}</strong> (${Math.round((fail / total) * 100)}%)</span>
        `;
    }

    if (total === 0) {
      drawEmptyCanvas(canvas, "No status data yet");
      return;
    }

    if (window.Chart) {
      state.charts.status = new window.Chart(canvas, {
        type: "doughnut",
        data: {
          labels: ["Success", "Failed"],
          datasets: [{
            data: [ok, fail],
            backgroundColor: ["rgba(20, 184, 166, 0.85)", "rgba(239, 68, 68, 0.85)"],
            borderColor: ["#14b8a6", "#ef4444"],
            borderWidth: 2,
            hoverOffset: 6,
          }],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          cutout: "66%",
          plugins: {
            legend: { display: false },
            tooltip: { backgroundColor: "rgba(7,14,34,0.95)", borderColor: "rgba(20,184,166,0.4)", borderWidth: 1 },
          },
        },
      });
      return;
    }

    // Offline fallback doughnut
    const { ctx, width, height } = prepCanvas(canvas);
    const cx = width / 2, cy = height / 2, r = Math.min(width, height) * 0.36;
    const okAngle = (ok / total) * Math.PI * 2;
    ctx.lineWidth = 22;
    ctx.strokeStyle = "#14b8a6"; ctx.beginPath(); ctx.arc(cx, cy, r, -Math.PI / 2, -Math.PI / 2 + okAngle); ctx.stroke();
    ctx.strokeStyle = "#ef4444"; ctx.beginPath(); ctx.arc(cx, cy, r, -Math.PI / 2 + okAngle, Math.PI * 1.5); ctx.stroke();
    ctx.fillStyle = "#f1f5f9"; ctx.font = "700 18px monospace"; ctx.textAlign = "center"; ctx.textBaseline = "middle";
    ctx.fillText(String(total), cx, cy);
  }

  function renderRulesChart(rules) {
    const canvas = $("rulesChart");
    if (!canvas) return;
    destroyChart("rules");

    if (!rules || rules.length === 0) {
      drawEmptyCanvas(canvas, "No rule signals triggered yet");
      return;
    }

    const labels = rules.map((r) => r.label);
    const counts = rules.map((r) => r.count);

    if (window.Chart) {
      state.charts.rules = new window.Chart(canvas, {
        type: "bar",
        data: {
          labels,
          datasets: [{
            label: "Triggers",
            data: counts,
            backgroundColor: "rgba(139, 92, 246, 0.72)",
            borderColor: "#a855f7",
            borderWidth: 1.5,
            borderRadius: 6,
            maxBarThickness: 22,
          }],
        },
        options: {
          indexAxis: "y",
          responsive: true,
          maintainAspectRatio: false,
          plugins: {
            legend: { display: false },
            tooltip: { backgroundColor: "rgba(7,14,34,0.95)", borderColor: "rgba(168,85,247,0.4)", borderWidth: 1 },
          },
          scales: {
            x: { beginAtZero: true, ticks: { color: "#64748b", precision: 0, font: { size: 10 } }, grid: { color: "rgba(148,163,184,0.08)" } },
            y: { ticks: { color: "#cbd5e1", font: { size: 10.5 } }, grid: { display: false } },
          },
        },
      });
      return;
    }

    // Offline horizontal bars fallback
    const { ctx, width, height } = prepCanvas(canvas);
    const maxVal = Math.max(1, ...counts);
    const rowH = Math.min(28, (height - 16) / labels.length);
    labels.forEach((lbl, i) => {
      const y = 10 + i * rowH;
      const bw = Math.max(6, ((width - 150) * counts[i]) / maxVal);
      ctx.fillStyle = "#cbd5e1"; ctx.font = "11px Inter, sans-serif"; ctx.textAlign = "left";
      ctx.fillText(lbl.slice(0, 18), 6, y + 12);
      ctx.fillStyle = "#8b5cf6";
      ctx.fillRect(126, y + 3, bw, 12);
      ctx.fillStyle = "#7dd3fc"; ctx.font = "10px monospace";
      ctx.fillText(String(counts[i]), 130 + bw, y + 12);
    });
  }

  // =========================================================================
  // Overview Loader (Dashboard KPIs, Charts, Feed)
  // =========================================================================
  async function loadOverview() {
    try {
      const data = await apiFetch("/api/overview");
      state.threshold = data.threshold ?? 40;

      // KPIs — strictly live backend values
      $("kpiTotalEvents").textContent = formatNumber(data.total_events);
      $("kpiTotalSub").textContent = `${formatNumber(data.sources?.synthetic || 0)} synthetic · ${formatNumber(data.sources?.csv_upload || 0)} CSV`;

      $("kpiAnomalies").textContent = formatNumber(data.detected_anomalies);
      $("kpiAnomaliesSub").textContent = `${data.anomaly_rate}% of total · threshold ≥ ${state.threshold}`;

      $("kpiCritical").textContent = formatNumber(data.critical_events);
      $("kpiCriticalSub").textContent = `${formatNumber(data.severity_distribution?.High || 0)} High · ${formatNumber(data.severity_distribution?.Medium || 0)} Medium`;

      $("kpiUniqueUsers").textContent = formatNumber(data.unique_users);
      $("kpiUsersSub").textContent = `${formatNumber(data.failed_logins)} failed attempts total`;

      $("heroThresholdVal").textContent = `≥ ${state.threshold} / 100`;
      $("heroAvgRiskVal").textContent = `${data.avg_risk_score} / 100`;
      $("heroUnlabeledVal").textContent = formatNumber(data.unlabeled_events);
      $("heroAlertBadge").textContent = data.critical_events > 0
        ? `${formatNumber(data.critical_events)} Critical Alert${data.critical_events === 1 ? "" : "s"}`
        : "No Critical Alerts";
      $("navEventsBadge").textContent = formatNumber(data.total_events);

      // Charts
      renderTimelineChart(data.timeline);
      renderRiskChart(data.risk_histogram);
      renderStatusChart(data.status_breakdown);
      renderRulesChart(data.rule_triggers);

      // Suspicious Activity Feed
      renderSuspiciousFeed(data.recent_suspicious || []);
    } catch (err) {
      showToast(`Failed to load overview: ${err.message}`, "error");
    }
  }

  function renderSuspiciousFeed(items) {
    const container = $("suspiciousFeed");
    if (!container) return;
    if (!items.length) {
      container.innerHTML = `<div class="empty-state-sm">No suspicious events above threshold ≥ ${escapeHtml(state.threshold)}.</div>`;
      return;
    }

    container.innerHTML = items.map((ev) => {
      const sev = severityClass(ev.severity);
      const color = severityColor(ev.risk_score);
      return `
        <button type="button" class="feed-item" data-event-id="${escapeHtml(ev.id)}">
          <div class="feed-left">
            <div class="feed-user">
              <span>${escapeHtml(ev.username)}</span>
              <span class="badge badge-${sev}">${escapeHtml(ev.severity)}</span>
            </div>
            <div class="feed-meta mono">${escapeHtml(ev.location)} · ${escapeHtml(ev.ip_address)}</div>
            <div class="feed-reason">${escapeHtml(ev.detection_reason_summary)}</div>
          </div>
          <div class="feed-score">
            <span class="score-num" style="color:${color}">${escapeHtml(ev.risk_score)}</span>
            <span class="cell-sub mono">${escapeHtml(ev.status)}</span>
          </div>
        </button>
      `;
    }).join("");

    container.querySelectorAll(".feed-item").forEach((btn) => {
      btn.addEventListener("click", () => openEventModal(Number(btn.dataset.eventId)));
    });
  }

  // =========================================================================
  // Tables (Dashboard Preview + Full Login Events Monitor)
  // =========================================================================
  function buildEventRowHtml(ev) {
    const sev = severityClass(ev.severity);
    const barColor = severityColor(ev.risk_score);
    const statusCls = ev.status === "success" ? "badge-success" : "badge-failed";
    const labelHint = ev.is_anomaly_label === null
      ? "unlabeled"
      : ev.is_anomaly_label === 1 ? "label: anomaly" : "label: normal";

    return `
      <tr data-event-id="${escapeHtml(ev.id)}" title="Click to inspect risk breakdown">
        <td>
          <div class="cell-user">
            <span>${escapeHtml(ev.username)}</span>
            <span class="cell-sub mono">${escapeHtml(ev.event_uid)} · ${escapeHtml(labelHint)}</span>
          </div>
        </td>
        <td>${escapeHtml(ev.location)}</td>
        <td class="mono">${escapeHtml(ev.ip_address)}</td>
        <td><span class="badge ${statusCls}">${escapeHtml(ev.status)}</span></td>
        <td>
          <div class="risk-inline">
            <span class="mono" style="color:${barColor};font-weight:700;min-width:26px">${escapeHtml(ev.risk_score)}</span>
            <div class="risk-mini-bar"><div class="risk-mini-fill" style="width:${Math.min(100, Math.max(0, Number(ev.risk_score)))}%;background:${barColor}"></div></div>
          </div>
        </td>
        <td><span class="badge badge-${sev}">${escapeHtml(ev.severity)}</span></td>
        <td class="cell-reason" title="${escapeHtml((ev.detection_reasons || []).join(' • '))}">${escapeHtml(ev.detection_reason_summary)}</td>
        <td class="mono" style="white-space:nowrap;font-size:0.76rem;color:#94a3b8">${escapeHtml(formatTimestamp(ev.timestamp))}</td>
      </tr>
    `;
  }

  async function loadDashboardPreview() {
    const tbody = $("dashboardEventsBody");
    if (!tbody) return;
    try {
      const data = await apiFetch("/api/events?sort_by=risk_score&sort_dir=desc&limit=10&offset=0");
      if (!data.events.length) {
        tbody.innerHTML = `<tr><td colspan="8" class="table-empty">No login events stored. Click "Generate Demo Logs" or upload a CSV file.</td></tr>`;
        return;
      }
      tbody.innerHTML = data.events.map(buildEventRowHtml).join("");
      tbody.querySelectorAll("tr[data-event-id]").forEach((tr) => {
        tr.addEventListener("click", () => openEventModal(Number(tr.dataset.eventId)));
      });
    } catch (err) {
      tbody.innerHTML = `<tr><td colspan="8" class="table-empty">Error loading events: ${escapeHtml(err.message)}</td></tr>`;
    }
  }

  async function loadEventsTable() {
    const tbody = $("eventsTableBody");
    if (!tbody) return;
    const q = state.eventsQuery;
    const params = new URLSearchParams({
      search: q.search,
      severity: q.severity,
      status: q.status,
      source: q.source,
      label_state: q.label_state,
      anomalies_only: String(q.anomalies_only),
      sort_by: q.sort_by,
      sort_dir: q.sort_dir,
      limit: String(q.limit),
      offset: String(q.offset),
    });

    try {
      const data = await apiFetch(`/api/events?${params.toString()}`);
      state.eventsFiltered = data.filtered;
      state.eventsTotal = data.total;
      $("navEventsBadge").textContent = formatNumber(data.total);

      const start = data.filtered === 0 ? 0 : data.offset + 1;
      const end = Math.min(data.offset + data.events.length, data.filtered);
      $("eventsCountLabel").textContent = `Showing ${formatNumber(start)}–${formatNumber(end)} of ${formatNumber(data.filtered)} matching (${formatNumber(data.total)} total)`;

      const currentPage = Math.floor(data.offset / data.limit) + 1;
      const totalPages = Math.max(1, Math.ceil(data.filtered / data.limit));
      $("pageIndicator").textContent = `Page ${currentPage} / ${totalPages}`;
      $("prevPageBtn").disabled = data.offset <= 0;
      $("nextPageBtn").disabled = data.offset + data.limit >= data.filtered;

      updateSortHeaders();

      if (!data.events.length) {
        tbody.innerHTML = `<tr><td colspan="8" class="table-empty">No events match your current filters.</td></tr>`;
        return;
      }

      tbody.innerHTML = data.events.map(buildEventRowHtml).join("");
      tbody.querySelectorAll("tr[data-event-id]").forEach((tr) => {
        tr.addEventListener("click", () => openEventModal(Number(tr.dataset.eventId)));
      });
    } catch (err) {
      tbody.innerHTML = `<tr><td colspan="8" class="table-empty">Failed to load events: ${escapeHtml(err.message)}</td></tr>`;
      showToast(`Events query failed: ${err.message}`, "error");
    }
  }

  function updateSortHeaders() {
    document.querySelectorAll("#eventsTable thead th[data-sort]").forEach((th) => {
      const col = th.dataset.sort;
      const icon = th.querySelector(".sort-icon");
      if (col === state.eventsQuery.sort_by) {
        th.classList.add("sorted");
        if (icon) icon.textContent = state.eventsQuery.sort_dir === "asc" ? "↑" : "↓";
      } else {
        th.classList.remove("sorted");
        if (icon) icon.textContent = "↕";
      }
    });
  }

  // =========================================================================
  // Forensic Event Detail Modal
  // =========================================================================
  async function openEventModal(eventId) {
    const overlay = $("eventModalOverlay");
    const body = $("modalBody");
    overlay.classList.remove("hidden");
    body.innerHTML = `<div class="empty-state-sm">Loading forensic breakdown for event #${escapeHtml(eventId)}...</div>`;

    try {
      const ev = await apiFetch(`/api/events/${eventId}`);
      $("modalEventUid").textContent = `${ev.event_uid} · ${ev.source === "csv_upload" ? "CSV Upload" : "Synthetic Demo Log"}`;
      $("modalTitle").textContent = `Account: ${ev.username}`;

      const score = Number(ev.risk_score || 0);
      const color = severityColor(score);
      const sev = severityClass(ev.severity);
      const circumference = 2 * Math.PI * 52;
      const dashOffset = circumference * (1 - Math.min(100, Math.max(0, score)) / 100);
      const labelText = ev.is_anomaly_label === null
        ? "Unknown (Excluded from Evaluation)"
        : ev.is_anomaly_label === 1 ? "Known Anomaly (1)" : "Known Normal (0)";

      const breakdownHtml = (ev.score_breakdown && ev.score_breakdown.length)
        ? ev.score_breakdown.map((b) => `
            <div class="breakdown-row">
              <div>
                <div class="breakdown-label">${escapeHtml(b.label)}</div>
                <div class="breakdown-detail">${escapeHtml(b.detail)}</div>
              </div>
              <span class="breakdown-pts">+${escapeHtml(b.points)} pts</span>
            </div>
          `).join("")
        : `<div class="breakdown-row clean">
            <div>
              <div class="breakdown-label">Clean Baseline Event</div>
              <div class="breakdown-detail">No suspicious indicators triggered for this login record.</div>
            </div>
            <span class="breakdown-pts" style="background:rgba(16,185,129,0.16);color:#6ee7b7">0 pts</span>
          </div>`;

      const locChips = (ev.user_context?.locations || []).map((loc) => {
        const flagged = Number(loc.anomaly_count || 0) > 0;
        return `<span class="loc-chip ${flagged ? "flagged" : ""}">${escapeHtml(loc.location)} (${escapeHtml(loc.count)}×)${flagged ? " ⚠" : ""}</span>`;
      }).join("") || `<span class="cell-sub">No location history</span>`;

      const recentRows = (ev.user_context?.recent_events || []).map((re) => `
        <tr>
          <td class="mono" style="font-size:0.74rem">${escapeHtml(formatTimestamp(re.timestamp))}</td>
          <td>${escapeHtml(re.location)}</td>
          <td class="mono" style="font-size:0.75rem">${escapeHtml(re.ip_address)}</td>
          <td><span class="badge ${re.status === "success" ? "badge-success" : "badge-failed"}">${escapeHtml(re.status)}</span></td>
          <td class="mono" style="color:${severityColor(re.risk_score)};font-weight:700">${escapeHtml(re.risk_score)}</td>
        </tr>
      `).join("");

      body.innerHTML = `
        <div class="forensic-top">
          <div class="gauge-box">
            <svg viewBox="0 0 120 120">
              <circle cx="60" cy="60" r="52" stroke="rgba(148,163,184,0.18)" stroke-width="10" fill="none" />
              <circle cx="60" cy="60" r="52" stroke="${color}" stroke-width="10" fill="none"
                stroke-linecap="round" stroke-dasharray="${circumference.toFixed(1)}" stroke-dashoffset="${dashOffset.toFixed(1)}" />
            </svg>
            <div class="gauge-center">
              <div class="gauge-score" style="color:${color}">${escapeHtml(score)}</div>
              <div class="gauge-cap">${escapeHtml(ev.severity)}</div>
            </div>
          </div>
          <div class="detail-kv-grid">
            <div class="kv-item">
              <div class="kv-label">IP Address</div>
              <div class="kv-value mono">${escapeHtml(ev.ip_address)}</div>
            </div>
            <div class="kv-item">
              <div class="kv-label">Location</div>
              <div class="kv-value">${escapeHtml(ev.location)}</div>
            </div>
            <div class="kv-item">
              <div class="kv-label">Timestamp</div>
              <div class="kv-value mono" style="font-size:0.78rem">${escapeHtml(formatTimestamp(ev.timestamp))}</div>
            </div>
            <div class="kv-item">
              <div class="kv-label">Status / Severity</div>
              <div class="kv-value">
                <span class="badge ${ev.status === "success" ? "badge-success" : "badge-failed"}">${escapeHtml(ev.status)}</span>
                <span class="badge badge-${sev}">${escapeHtml(ev.severity)}</span>
              </div>
            </div>
            <div class="kv-item">
              <div class="kv-label">Device / Client</div>
              <div class="kv-value" style="font-size:0.79rem">${escapeHtml(ev.device)}</div>
            </div>
            <div class="kv-item">
              <div class="kv-label">Ground-Truth Label</div>
              <div class="kv-value" style="font-size:0.79rem">${escapeHtml(labelText)}</div>
            </div>
          </div>
        </div>

        <div>
          <div class="modal-section-title">Explainable Risk Score Breakdown (Capped at 100 · Threshold ≥ ${escapeHtml(ev.threshold)})</div>
          <div class="breakdown-list">${breakdownHtml}</div>
        </div>

        <div>
          <div class="modal-section-title">Account Location History (${escapeHtml(ev.username)})</div>
          <div class="chips-wrap">${locChips}</div>
        </div>

        <div>
          <div class="modal-section-title">Recent Account Login Timeline</div>
          <div class="table-responsive">
            <table class="data-table" style="min-width:520px">
              <thead><tr><th>Timestamp</th><th>Location</th><th>IP</th><th>Status</th><th>Score</th></tr></thead>
              <tbody>${recentRows}</tbody>
            </table>
          </div>
        </div>
      `;
    } catch (err) {
      body.innerHTML = `<div class="upload-feedback error">Failed to load event details: ${escapeHtml(err.message)}</div>`;
    }
  }

  function closeEventModal() {
    $("eventModalOverlay").classList.add("hidden");
  }

  // =========================================================================
  // Evaluation Loader (Confusion Matrix & False-Positive Metrics)
  // =========================================================================
  async function loadEvaluation() {
    try {
      const data = await apiFetch("/api/evaluation");

      $("evalExcludedBadge").textContent = `${formatNumber(data.excluded_unlabeled_count)} unlabeled excluded`;
      $("evalExcludedCount").textContent = formatNumber(data.excluded_unlabeled_count);
      $("evalTotalLabeled").textContent = formatNumber(data.evaluated_count);
      $("evalThresholdPill").textContent = `Threshold ≥ ${data.threshold}`;
      $("evalMethodologyNote").textContent = data.methodology_note;

      const setMetric = (valId, barId, pct) => {
        $(valId).textContent = data.evaluated_count > 0 ? `${pct.toFixed(1)}%` : "—";
        $(barId).style.width = `${data.evaluated_count > 0 ? Math.min(100, Math.max(0, pct)) : 0}%`;
      };

      setMetric("metricPrecision", "barPrecision", data.precision_pct);
      setMetric("metricRecall", "barRecall", data.recall_pct);
      setMetric("metricFpr", "barFpr", data.false_positive_rate_pct);
      setMetric("metricAccuracy", "barAccuracy", data.accuracy_pct);
      setMetric("metricF1", "barF1", data.f1_score_pct);

      $("cmTp").textContent = formatNumber(data.tp);
      $("cmTn").textContent = formatNumber(data.tn);
      $("cmFp").textContent = formatNumber(data.fp);
      $("cmFn").textContent = formatNumber(data.fn);

      // Scenario detection breakdown
      const scenContainer = $("scenarioList");
      const scenarios = data.scenario_breakdown || [];
      if (!scenarios.length) {
        scenContainer.innerHTML = `<div class="empty-state-sm">No labeled attack scenarios available for evaluation.</div>`;
      } else {
        scenContainer.innerHTML = scenarios.map((sc) => `
          <div class="scenario-item">
            <div class="scenario-top">
              <span class="scenario-name">${escapeHtml(prettyScenario(sc.scenario))}</span>
              <span class="scenario-stats">${escapeHtml(sc.flagged)}/${escapeHtml(sc.total)} caught (${escapeHtml(sc.detection_rate_pct)}%) · avg ${escapeHtml(sc.avg_score)}</span>
            </div>
            <div class="scenario-bar">
              <div class="scenario-bar-fill" style="width:${Math.min(100, Math.max(0, Number(sc.detection_rate_pct)))}%"></div>
            </div>
          </div>
        `).join("");
      }

      // FP / FN examples
      renderExampleList("fpExamplesList", data.false_positive_examples, "Zero false positives — no normal events crossed the alert threshold.");
      renderExampleList("fnExamplesList", data.false_negative_examples, "Zero false negatives — all known anomalies crossed the alert threshold.");
    } catch (err) {
      showToast(`Failed to load evaluation metrics: ${err.message}`, "error");
    }
  }

  function renderExampleList(containerId, items, emptyMessage) {
    const el = $(containerId);
    if (!el) return;
    if (!items || !items.length) {
      el.innerHTML = `<div class="empty-state-sm">${escapeHtml(emptyMessage)}</div>`;
      return;
    }
    el.innerHTML = items.map((ev) => `
      <button type="button" class="feed-item" data-event-id="${escapeHtml(ev.id)}">
        <div class="feed-left">
          <div class="feed-user">
            <span>${escapeHtml(ev.username)}</span>
            <span class="badge badge-${severityClass(ev.severity)}">${escapeHtml(ev.severity)}</span>
            ${ev.attack_scenario ? `<span class="cell-sub">(${escapeHtml(prettyScenario(ev.attack_scenario))})</span>` : ""}
          </div>
          <div class="feed-meta mono">${escapeHtml(ev.location)} · ${escapeHtml(ev.ip_address)}</div>
          <div class="feed-reason">${escapeHtml(ev.detection_reason_summary)}</div>
        </div>
        <div class="feed-score">
          <span class="score-num" style="color:${severityColor(ev.risk_score)}">${escapeHtml(ev.risk_score)}</span>
        </div>
      </button>
    `).join("");

    el.querySelectorAll(".feed-item").forEach((btn) => {
      btn.addEventListener("click", () => openEventModal(Number(btn.dataset.eventId)));
    });
  }

  // =========================================================================
  // Data Generation & Reset Actions
  // =========================================================================
  async function generateDemoLogs(count = 240, mode = "replace", includeUnlabeled = true) {
    if (state.isBusy) return;
    state.isBusy = true;
    const buttons = [$("headerGenerateBtn"), $("heroGenerateBtn"), $("stripGenerateBtn"), $("generateCustomBtn")].filter(Boolean);
    buttons.forEach((b) => (b.disabled = true));

    try {
      showToast(`Generating ${count} synthetic login events...`, "info", 2400);
      const res = await apiFetch("/api/generate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ count: Number(count), mode, include_unlabeled: Boolean(includeUnlabeled) }),
      });
      showToast(res.message, "success", 4500);
      await refreshAll();
    } catch (err) {
      showToast(`Generation failed: ${err.message}`, "error", 5500);
    } finally {
      state.isBusy = false;
      buttons.forEach((b) => (b.disabled = false));
    }
  }

  async function resetDatabase() {
    try {
      const res = await apiFetch("/api/reset", { method: "DELETE" });
      $("confirmModalOverlay").classList.add("hidden");
      showToast(res.message, "warning", 4000);
      await refreshAll();
    } catch (err) {
      showToast(`Reset failed: ${err.message}`, "error");
    }
  }

  async function refreshAll() {
    await loadHealth();
    if (state.currentView === "dashboard") {
      await Promise.all([loadOverview(), loadDashboardPreview()]);
    } else if (state.currentView === "events") {
      await loadEventsTable();
    } else if (state.currentView === "evaluation") {
      await loadEvaluation();
    } else {
      await loadOverview();
    }
  }

  // =========================================================================
  // CSV Upload with Real Progress Bar (XHR)
  // =========================================================================
  function setSelectedFile(file) {
    if (!file) {
      state.selectedFile = null;
      $("selectedFileBadge").classList.add("hidden");
      $("uploadSubmitBtn").disabled = true;
      $("clearFileBtn").disabled = true;
      return;
    }
    if (!file.name.toLowerCase().endsWith(".csv")) {
      showToast("Please select a valid .csv file.", "error");
      showUploadFeedback("error", `Invalid file "${file.name}". Only .csv files are supported.`);
      return;
    }
    state.selectedFile = file;
    const sizeKb = (file.size / 1024).toFixed(1);
    $("selectedFileBadge").textContent = `${file.name} (${sizeKb} KB)`;
    $("selectedFileBadge").classList.remove("hidden");
    $("uploadSubmitBtn").disabled = false;
    $("clearFileBtn").disabled = false;
    $("uploadFeedback").classList.add("hidden");
  }

  function showUploadFeedback(kind, message, warnings = []) {
    const box = $("uploadFeedback");
    box.className = `upload-feedback ${kind}`;
    let html = `<div><strong>${kind === "success" ? "Upload Complete:" : "Validation Error:"}</strong> ${escapeHtml(message)}</div>`;
    if (warnings && warnings.length) {
      html += `<ul>${warnings.map((w) => `<li>${escapeHtml(w)}</li>`).join("")}</ul>`;
    }
    box.innerHTML = html;
    box.classList.remove("hidden");
  }

  function uploadCsvFile(file, mode, progressWrapEl, progressFillEl, progressTextEl, showInlineFeedback = true) {
    return new Promise((resolve, reject) => {
      if (!file) {
        reject(new Error("No file selected."));
        return;
      }
      if (!file.name.toLowerCase().endsWith(".csv")) {
        const msg = "Only .csv files are accepted.";
        showToast(msg, "error");
        if (showInlineFeedback) showUploadFeedback("error", msg);
        reject(new Error(msg));
        return;
      }

      const formData = new FormData();
      formData.append("mode", mode);
      formData.append("file", file, file.name);

      progressWrapEl.classList.remove("hidden");
      progressFillEl.style.width = "10%";
      progressTextEl.textContent = "10% uploading";

      const xhr = new XMLHttpRequest();
      xhr.open("POST", `/api/upload?mode=${encodeURIComponent(mode)}`, true);

      xhr.upload.onprogress = (evt) => {
        if (evt.lengthComputable) {
          const pct = Math.min(92, Math.max(10, Math.round((evt.loaded / evt.total) * 90)));
          progressFillEl.style.width = `${pct}%`;
          progressTextEl.textContent = `${pct}% uploading`;
        }
      };

      xhr.onload = async () => {
        let data = null;
        try {
          data = JSON.parse(xhr.responseText || "{}");
        } catch {
          data = {};
        }

        if (xhr.status >= 200 && xhr.status < 300) {
          progressFillEl.style.width = "100%";
          progressTextEl.textContent = "100% scored";
          showToast(data.message || "CSV uploaded and analyzed.", "success", 5000);
          if (showInlineFeedback) {
            showUploadFeedback("success", data.message || "Imported successfully.", data.warnings || []);
          }
          await refreshAll();
          setTimeout(() => progressWrapEl.classList.add("hidden"), 2200);
          resolve(data);
        } else {
          const errMsg = data.detail || data.message || `Upload failed (HTTP ${xhr.status})`;
          progressFillEl.style.width = "0%";
          progressTextEl.textContent = "Failed";
          showToast(errMsg, "error", 6000);
          if (showInlineFeedback) showUploadFeedback("error", errMsg);
          setTimeout(() => progressWrapEl.classList.add("hidden"), 1800);
          reject(new Error(errMsg));
        }
      };

      xhr.onerror = () => {
        const msg = "Network error while uploading CSV file.";
        progressWrapEl.classList.add("hidden");
        showToast(msg, "error");
        if (showInlineFeedback) showUploadFeedback("error", msg);
        reject(new Error(msg));
      };

      xhr.send(formData);
    });
  }

  // =========================================================================
  // Event Listeners Binding
  // =========================================================================
  function bindEvents() {
    // Sidebar nav
    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.addEventListener("click", () => switchView(btn.dataset.view));
    });
    $("menuToggleBtn").addEventListener("click", openSidebar);
    $("sidebarCloseBtn").addEventListener("click", closeSidebar);
    $("sidebarBackdrop").addEventListener("click", closeSidebar);

    // Quick navigation buttons
    $("heroUploadBtn").addEventListener("click", () => switchView("upload"));
    $("heroEvalBtn").addEventListener("click", () => switchView("evaluation"));
    $("eventsToUploadBtn").addEventListener("click", () => switchView("upload"));
    $("goToEventsBtn").addEventListener("click", () => switchView("events"));
    $("viewAllSuspiciousBtn").addEventListener("click", () => {
      state.eventsQuery.anomalies_only = true;
      $("filterAnomaliesOnly").checked = true;
      state.eventsQuery.sort_by = "risk_score";
      state.eventsQuery.sort_dir = "desc";
      state.eventsQuery.offset = 0;
      switchView("events");
    });

    // Generate Demo Logs buttons
    $("headerGenerateBtn").addEventListener("click", () => generateDemoLogs(240, "replace", true));
    $("heroGenerateBtn").addEventListener("click", () => generateDemoLogs(240, "replace", true));
    $("stripGenerateBtn").addEventListener("click", () => generateDemoLogs(240, "replace", true));

    // Sync range & number input for custom generator
    $("genCountRange").addEventListener("input", (e) => {
      $("genCountInput").value = e.target.value;
    });
    $("genCountInput").addEventListener("input", (e) => {
      const val = Math.max(40, Math.min(2000, Number(e.target.value) || 240));
      $("genCountRange").value = Math.min(1000, val);
    });
    $("generateCustomBtn").addEventListener("click", () => {
      const count = Math.max(40, Math.min(2000, Number($("genCountInput").value) || 240));
      const modeEl = document.querySelector('input[name="genMode"]:checked');
      const mode = modeEl ? modeEl.value : "replace";
      const includeUnlabeled = $("genIncludeUnlabeled").checked;
      generateDemoLogs(count, mode, includeUnlabeled);
    });

    // Quick CSV Upload on Dashboard
    $("quickCsvInput").addEventListener("change", (e) => {
      const file = e.target.files?.[0];
      if (!file) return;
      uploadCsvFile(
        file,
        "append",
        $("quickUploadProgress"),
        $("quickProgressFill"),
        $("quickProgressText"),
        false,
      ).catch(() => {});
      e.target.value = "";
    });

    // Dedicated Upload View Drop Zone
    const dropZone = $("dropZone");
    const csvInput = $("csvFileInput");
    dropZone.addEventListener("click", () => csvInput.click());
    dropZone.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        csvInput.click();
      }
    });
    dropZone.addEventListener("dragover", (e) => {
      e.preventDefault();
      dropZone.classList.add("dragover");
    });
    dropZone.addEventListener("dragleave", () => dropZone.classList.remove("dragover"));
    dropZone.addEventListener("drop", (e) => {
      e.preventDefault();
      dropZone.classList.remove("dragover");
      const file = e.dataTransfer?.files?.[0];
      if (file) setSelectedFile(file);
    });
    csvInput.addEventListener("change", (e) => {
      const file = e.target.files?.[0];
      if (file) setSelectedFile(file);
    });
    $("clearFileBtn").addEventListener("click", () => {
      csvInput.value = "";
      setSelectedFile(null);
      $("uploadFeedback").classList.add("hidden");
    });
    $("uploadSubmitBtn").addEventListener("click", () => {
      if (!state.selectedFile) return;
      const modeEl = document.querySelector('input[name="uploadMode"]:checked');
      const mode = modeEl ? modeEl.value : "append";
      $("uploadSubmitBtn").disabled = true;
      uploadCsvFile(
        state.selectedFile,
        mode,
        $("uploadProgressWrap"),
        $("uploadProgressFill"),
        $("uploadProgressText"),
        true,
      )
        .then(() => {
          csvInput.value = "";
          setSelectedFile(null);
        })
        .catch(() => {
          $("uploadSubmitBtn").disabled = false;
        });
    });

    // Events Table filters & sorting
    $("eventsSearchInput").addEventListener("input", (e) => {
      clearTimeout(state.searchTimer);
      state.searchTimer = setTimeout(() => {
        state.eventsQuery.search = e.target.value.trim();
        state.eventsQuery.offset = 0;
        loadEventsTable();
      }, 240);
    });
    $("filterSeverity").addEventListener("change", (e) => {
      state.eventsQuery.severity = e.target.value;
      state.eventsQuery.offset = 0;
      loadEventsTable();
    });
    $("filterStatus").addEventListener("change", (e) => {
      state.eventsQuery.status = e.target.value;
      state.eventsQuery.offset = 0;
      loadEventsTable();
    });
    $("filterSource").addEventListener("change", (e) => {
      state.eventsQuery.source = e.target.value;
      state.eventsQuery.offset = 0;
      loadEventsTable();
    });
    $("filterLabel").addEventListener("change", (e) => {
      state.eventsQuery.label_state = e.target.value;
      state.eventsQuery.offset = 0;
      loadEventsTable();
    });
    $("filterAnomaliesOnly").addEventListener("change", (e) => {
      state.eventsQuery.anomalies_only = e.target.checked;
      state.eventsQuery.offset = 0;
      loadEventsTable();
    });
    $("eventsRefreshBtn").addEventListener("click", loadEventsTable);
    $("evalRefreshBtn").addEventListener("click", loadEvaluation);

    document.querySelectorAll("#eventsTable thead th[data-sort]").forEach((th) => {
      th.addEventListener("click", () => {
        const col = th.dataset.sort;
        if (state.eventsQuery.sort_by === col) {
          state.eventsQuery.sort_dir = state.eventsQuery.sort_dir === "asc" ? "desc" : "asc";
        } else {
          state.eventsQuery.sort_by = col;
          state.eventsQuery.sort_dir = col === "risk_score" || col === "timestamp" ? "desc" : "asc";
        }
        state.eventsQuery.offset = 0;
        loadEventsTable();
      });
    });

    $("prevPageBtn").addEventListener("click", () => {
      state.eventsQuery.offset = Math.max(0, state.eventsQuery.offset - state.eventsQuery.limit);
      loadEventsTable();
    });
    $("nextPageBtn").addEventListener("click", () => {
      if (state.eventsQuery.offset + state.eventsQuery.limit < state.eventsFiltered) {
        state.eventsQuery.offset += state.eventsQuery.limit;
        loadEventsTable();
      }
    });

    // Modals
    $("modalCloseBtn").addEventListener("click", closeEventModal);
    $("eventModalOverlay").addEventListener("click", (e) => {
      if (e.target === $("eventModalOverlay")) closeEventModal();
    });

    $("resetDbBtn").addEventListener("click", () => $("confirmModalOverlay").classList.remove("hidden"));
    $("confirmCloseBtn").addEventListener("click", () => $("confirmModalOverlay").classList.add("hidden"));
    $("confirmCancelBtn").addEventListener("click", () => $("confirmModalOverlay").classList.add("hidden"));
    $("confirmModalOverlay").addEventListener("click", (e) => {
      if (e.target === $("confirmModalOverlay")) $("confirmModalOverlay").classList.add("hidden");
    });
    $("confirmResetBtn").addEventListener("click", resetDatabase);

    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        closeEventModal();
        $("confirmModalOverlay").classList.add("hidden");
        closeSidebar();
      }
    });
  }

  // =========================================================================
  // Initialization
  // =========================================================================
  document.addEventListener("DOMContentLoaded", () => {
    bindEvents();
    loadHealth();
    loadOverview();
    loadDashboardPreview();
  });
})();