// Dashboard data loading. Scan Now lives in app.js (navbar, global).

let _cvePublishChart = null;
let _cvePublishData = null;
let _jobHealthPollTimer = null;
const _kpiPrev = {};
const HEATMAP_YEARS_BACK = 2;
const MIN_TOOL_YEAR = 2026;

function _setKpi(id, val) {
  const el = document.getElementById(id);
  if (!el) return;
  const text = String(val);
  if (_kpiPrev[id] !== undefined && _kpiPrev[id] !== text) {
    el.classList.remove("count-flash");
    void el.offsetWidth;
    el.classList.add("count-flash");
    el.addEventListener("animationend", () => el.classList.remove("count-flash"), { once: true });
  }
  el.textContent = text;
  _kpiPrev[id] = text;
}

async function loadOverview() {
  const res = await api("/api/dashboard/overview");
  if (!res.ok) return;
  const d = await res.json();

  _setKpi("kpi-assets", d.total_assets);

  document.getElementById("last-sync-text").textContent =
    d.last_sync
      ? "Last sync: " + formatRelativeTime(d.last_sync) + " · " + (d.last_sync_count || 0) + " items"
      : "Never synced";

  // ── Warnings banner ──────────────────────────────────────────────────────
  _renderWarnings(d);
}

// Each stat-bar chip below mirrors the summary strip of its source page,
// so the dashboard stays in lock-step with what an operator sees when
// they navigate to /vulnerabilities, /news, or /github.

async function loadVulnStats() {
  // Default Vulnerabilities-page view: status=open. Other filters left at
  // their backend defaults so the count matches a fresh visit to the page.
  const res = await api("/api/matches/stats?status=open");
  if (!res.ok) return;
  const d = await res.json();
  _setKpi("kpi-vuln-total",    d.total);
  _setKpi("kpi-vuln-critical", d.critical);
  _setKpi("kpi-vuln-high",     d.high);
  _setKpi("kpi-vuln-medium",   d.medium);
  _setKpi("kpi-vuln-low",      d.low);
  _setKpi("kpi-vuln-kev",      d.kev);
}

function _populateIntelChip(d) {
  _setKpi("kpi-intel-total",    d.total || 0);
  _setKpi("kpi-intel-critical", d.critical || 0);
  _setKpi("kpi-intel-high",     d.high || 0);
  _setKpi("kpi-intel-medium",   d.medium || 0);
  _setKpi("kpi-intel-low",      d.low || 0);
  _setKpi("kpi-intel-kev",      d.kev || 0);
}

async function loadGHSAStats() {
  // Dashboard GHSA chip reflects only advisories matching the user's
  // watchlist pills on /github (watchlist=true & all_time=true).
  const res = await api("/api/github/stats?watchlist=true&all_time=true");
  if (!res.ok) return;
  const d = await res.json();
  _setKpi("kpi-ghsa-total",    d.total);
  _setKpi("kpi-ghsa-critical", d.critical);
  _setKpi("kpi-ghsa-high",     d.high);
  _setKpi("kpi-ghsa-medium",   d.medium);
  _setKpi("kpi-ghsa-low",      d.low);
}

const _RERUNNABLE_JOBS = new Set([
  "cve_fetch", "cpe_refresh", "ghsa_fetch", "match_scan",
  "kev_refresh", "manual_scan", "watchlist_fetch", "epss_refresh",
  "retention_cleanup",
]);

function _isAdmin() {
  return window._role === "admin" || window._role === "superadmin";
}

async function _rerunJob(jobName, btn) {
  // Disable to prevent double-clicks; restore label on failure so the user
  // can retry. Server enforces admin gating (A3) — UI also hides for
  // analysts but never trust the client.
  btn.disabled = true;
  const isIconBtn = btn.classList.contains("job-rerun-btn");
  const orig = btn.textContent;
  if (!isIconBtn) btn.textContent = "Queuing…";
  try {
    const res = await window.api("/api/jobs/run/" + encodeURIComponent(jobName), { method: "POST" });
    if (res.ok) {
      window.toast(jobName + " queued — check Jobs page for status", "success");
      setTimeout(() => { loadOverview(); loadJobHealth(); }, 1200);
      if (isIconBtn) setTimeout(() => { btn.disabled = false; }, 2500);
    } else {
      const d = await res.json().catch(() => ({}));
      window.toast(d.detail || ("Failed to queue " + jobName), "danger");
      btn.disabled = false;
      if (!isIconBtn) btn.textContent = orig;
    }
  } catch (e) {
    window.toast("Network error queuing " + jobName, "danger");
    btn.disabled = false;
    if (!isIconBtn) btn.textContent = orig;
  }
}

function _renderWarnings(d) {
  const warnEl = document.getElementById("dash-warnings");
  if (!warnEl) return;
  warnEl.replaceChildren();

  const items = [];

  if (d.sync_stale) {
    items.push({
      type: "warning",
      text: d.last_sync
        ? "Last successful sync was over 24 hours ago — CVE data may be outdated."
        : "CVE data has never been synced.",
    });
  }

  for (const job of (d.failed_jobs || [])) {
    items.push({
      type: "danger",
      jobName: job.job_name,
      text: "Job %job% failed"
        + (job.failed_at ? " " + window.formatRelativeTime(job.failed_at) : "")
        + (job.error ? ": " + job.error : ""),
    });
  }

  if (!items.length) {
    warnEl.style.display = "none";
    return;
  }

  const admin = _isAdmin();
  items.forEach(b => {
    const row = document.createElement("div");
    row.className = "alert alert-" + b.type + " py-2 px-3 mb-2 d-flex align-items-center justify-content-between";
    row.style.fontSize = "var(--text-sm)";

    const span = document.createElement("span");
    if (b.jobName) {
      // Render "Job <strong>cve_fetch</strong> failed 5m ago: ..." with safe DOM
      const parts = b.text.split("%job%");
      span.append(parts[0]);
      const strong = document.createElement("strong");
      strong.textContent = b.jobName;
      span.appendChild(strong);
      if (parts[1]) span.append(parts[1]);
    } else {
      span.textContent = b.text;
    }
    row.appendChild(span);

    const actions = document.createElement("div");
    actions.className = "d-flex align-items-center gap-2 ms-3 flex-shrink-0";

    if (b.jobName && admin && _RERUNNABLE_JOBS.has(b.jobName)) {
      const rerun = document.createElement("button");
      rerun.type = "button";
      rerun.className = "btn btn-sm btn-outline-secondary py-0";
      rerun.style.fontSize = "var(--text-xs)";
      rerun.textContent = "Rerun";
      rerun.title = "Queue another " + b.jobName + " run";
      rerun.addEventListener("click", () => _rerunJob(b.jobName, rerun));
      actions.appendChild(rerun);
    }

    const link = document.createElement("a");
    link.href = "/admin/jobs";
    link.className = "text-decoration-none small";
    link.textContent = "View jobs →";
    actions.appendChild(link);

    row.appendChild(actions);
    warnEl.appendChild(row);
  });
  warnEl.style.display = "";
}

// ── 7d-vs-prev-7d trend (based on current proper detections + watchlist counts)
async function loadTrend() {
  const res = await api("/api/dashboard/timeline?days=14");
  if (!res.ok) return;
  const points = await res.json();
  const now = Date.now();
  const ms7 = 7 * 86400000;
  let last7 = 0, prev7 = 0;
  for (const p of points) {
    const age = now - window.parseUtc(p.date).getTime();
    const total = (p.count || 0) + (p.intel_count || 0) + (p.ghsa_count || 0);
    if (age <= ms7)          last7 += total;
    else if (age <= 2 * ms7) prev7 += total;
  }
  const trendEl = document.getElementById("kpi-trend");
  if (!trendEl) return;
  if (last7 === 0 && prev7 === 0) {
    trendEl.textContent = "—";
    trendEl.className = "dash-stat-value dash-trend-flat";
    return;
  }
  const pct = prev7 === 0 ? (last7 > 0 ? 100 : 0) : Math.round((last7 - prev7) / prev7 * 100);
  const arrow = pct > 0 ? "↑" : pct < 0 ? "↓" : "→";
  trendEl.textContent = arrow + " " + Math.abs(pct) + "%";
  trendEl.className = "dash-stat-value " + (pct > 0 ? "dash-trend-up" : pct < 0 ? "dash-trend-down" : "dash-trend-flat");
}

// ── Detections heatmap (GitHub-contributions style) ────────────────────────

const _MONTH_NAMES = ["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"];
const _DAY_LABELS  = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

function _isoDate(d) {
  return d.getFullYear() + "-" +
    String(d.getMonth() + 1).padStart(2, "0") + "-" +
    String(d.getDate()).padStart(2, "0");
}

function _tier(n, max) {
  if (!n || n <= 0) return 0;
  if (max <= 1) return 1;
  const r = n / max;
  if (r <= 0.25) return 1;
  if (r <= 0.5)  return 2;
  if (r <= 0.75) return 3;
  return 4;
}

function _feedTier(n, max) {
  if (!n || n <= 0) return 0;
  if (max <= 1) return 1;
  const r = n / max;
  if (r <= 0.33) return 1;
  if (r <= 0.66) return 2;
  return 3;
}

function _getHeatmapTipEl() {
  let el = document.getElementById("heatmap-floating-tip");
  if (!el) {
    el = document.createElement("div");
    el.id = "heatmap-floating-tip";
    el.className = "heatmap-floating-tip";
    document.body.appendChild(el);
  }
  return el;
}

function _wireHeatmapHover(wrap) {
  if (wrap.dataset.hoverWired) return;
  wrap.dataset.hoverWired = "1";
  const show = (target) => {
    const cell = target && target.closest ? target.closest(".heatmap-cell[data-tip]") : null;
    const tipEl = _getHeatmapTipEl();
    if (!cell) {
      tipEl.classList.remove("visible");
      return;
    }
    tipEl.textContent = cell.dataset.tip;
    tipEl.classList.add("visible");
    const rect = cell.getBoundingClientRect();
    const tipRect = tipEl.getBoundingClientRect();
    let left = rect.left + rect.width / 2 - tipRect.width / 2;
    left = Math.max(8, Math.min(window.innerWidth - tipRect.width - 8, left));
    let top = rect.top - tipRect.height - 7;
    if (top < 8) top = rect.bottom + 7;
    tipEl.style.left = Math.round(left) + "px";
    tipEl.style.top = Math.round(top) + "px";
  };
  const hide = () => {
    const el = document.getElementById("heatmap-floating-tip");
    if (el) el.classList.remove("visible");
  };
  wrap.addEventListener("mouseover", (e) => show(e.target));
  wrap.addEventListener("mouseout", (e) => {
    if (!e.relatedTarget || !wrap.contains(e.relatedTarget)) hide();
    else if (!e.relatedTarget.closest(".heatmap-cell[data-tip]")) hide();
  });
  wrap.addEventListener("focusin", (e) => show(e.target));
  wrap.addEventListener("focusout", hide);
  window.addEventListener("scroll", hide, { passive: true });
}

async function loadHeatmap(year) {
  const wrap = document.getElementById("heatmap-timeline");
  if (!wrap) return;
  _wireHeatmapHover(wrap);
  const existingTip = document.getElementById("heatmap-floating-tip");
  if (existingTip) existingTip.classList.remove("visible");

  const res = await api("/api/dashboard/timeline?year=" + year);
  if (!res.ok) return;
  const points = await res.json();
  const byDate = {};
  let maxCount = 0;
  let maxFeedCount = 0;
  let totalDetections = 0;
  let totalIntel = 0;
  let totalGhsa = 0;
  let activeDays = 0;
  for (const p of points) {
    const key = (p.date || "").slice(0, 10);
    byDate[key] = p;
    const assetN = p.count || 0;
    const intelN = p.intel_count || 0;
    const ghsaN = p.ghsa_count || 0;
    const feedN = intelN + ghsaN;
    if (assetN > maxCount) maxCount = assetN;
    if (feedN > maxFeedCount) maxFeedCount = feedN;
    totalDetections += assetN;
    totalIntel += intelN;
    totalGhsa += ghsaN;
    if (assetN > 0 || feedN > 0) {
      activeDays += 1;
    }
  }

  const summaryEl = document.getElementById("heatmap-year-summary");
  if (summaryEl) {
    summaryEl.replaceChildren();
    if (totalDetections === 0 && totalIntel === 0 && totalGhsa === 0) {
      summaryEl.className = "text-muted text-xs fw-normal";
      summaryEl.textContent = "No findings in " + year;
    } else {
      summaryEl.className = "d-inline-flex align-items-center gap-2 flex-wrap text-xs fw-normal";
      const makeChip = (dotColor, value, label, href) => {
        const el = document.createElement(href ? "a" : "span");
        el.className = "heatmap-stat-chip text-decoration-none";
        if (href) el.href = href;
        const dot = document.createElement("span");
        dot.className = "heatmap-stat-dot";
        dot.style.background = dotColor;
        const strong = document.createElement("strong");
        strong.style.color = "var(--text-primary)";
        strong.textContent = value.toLocaleString();
        el.appendChild(dot);
        el.appendChild(strong);
        el.appendChild(document.createTextNode(" " + label));
        return el;
      };
      summaryEl.appendChild(makeChip("var(--sev-medium)", totalDetections, totalDetections === 1 ? "Asset" : "Assets", "/matches"));
      summaryEl.appendChild(makeChip("var(--text-secondary)", totalIntel, "Intel", "/news"));
      summaryEl.appendChild(makeChip("#3b82f6", totalGhsa, "GitHub", "/github"));
      const daysSpan = document.createElement("span");
      daysSpan.className = "text-muted";
      daysSpan.textContent = "· " + activeDays + " active day" + (activeDays === 1 ? "" : "s");
      summaryEl.appendChild(daysSpan);
    }
  }

  wrap.replaceChildren();

  // Day labels column (Sun -> Sat down the left edge).
  const dayLabels = document.createElement("div");
  dayLabels.className = "heatmap-day-labels";
  for (const dl of _DAY_LABELS) {
    const s = document.createElement("span");
    s.textContent = dl;
    dayLabels.appendChild(s);
  }
  wrap.appendChild(dayLabels);

  // Main column: one row of month labels on top, one row of 12 month grids
  // below. Each month is its own sub-grid so months read as discrete blocks
  // with real spacing - no more seam-line workaround for boundary detection.
  const main = document.createElement("div");
  main.className = "heatmap-main";
  const labelsRow = document.createElement("div");
  labelsRow.className = "heatmap-month-labels";
  const gridsRow  = document.createElement("div");
  gridsRow.className = "heatmap-month-grids";

  for (let m = 0; m < 12; m++) {
    const monthStart  = new Date(year, m, 1);
    const daysInMonth = new Date(year, m + 1, 0).getDate();
    const startDow    = monthStart.getDay();
    const weeks       = Math.ceil((daysInMonth + startDow) / 7);

    // Each month grid spans `weeks` columns; width is computed inline so the
    // matching month label sits exactly above it.
    const widthCalc = "calc(" + weeks + " * var(--heatmap-cell-size) + " +
                      (weeks - 1) + " * var(--heatmap-cell-gap))";

    const label = document.createElement("div");
    label.className = "heatmap-month-label";
    label.textContent = _MONTH_NAMES[m];
    label.style.flex = "0 0 " + widthCalc;
    labelsRow.appendChild(label);

    const monthGrid = document.createElement("div");
    monthGrid.className = "heatmap-month-grid";
    monthGrid.style.flex = "0 0 " + widthCalc;

    const cur = new Date(monthStart);
    cur.setDate(monthStart.getDate() - startDow);
    for (let w = 0; w < weeks; w++) {
      for (let row = 0; row < 7; row++) {
        const dayDate = new Date(cur);
        dayDate.setDate(cur.getDate() + row);
        const cell = document.createElement("div");
        cell.className = "heatmap-cell";
        const inMonth =
          dayDate.getFullYear() === year && dayDate.getMonth() === m;
        if (!inMonth) {
          cell.classList.add("empty");
        } else {
          const key = _isoDate(dayDate);
          const p = byDate[key];
          const n = p ? (p.count || 0) : 0;
          const intelN = p ? (p.intel_count || 0) : 0;
          const ghsaN = p ? (p.ghsa_count || 0) : 0;
          const feedN = intelN + ghsaN;
          if (n > 0) {
            const t = _tier(n, maxCount);
            if (t > 0) cell.classList.add("tier-" + t);
          } else if (feedN > 0) {
            const ft = _feedTier(feedN, maxFeedCount);
            if (ft > 0) cell.classList.add("feed-tier-" + ft);
          }
          if (p && p.by_severity && p.by_severity.CRITICAL > 0) {
            cell.classList.add("has-critical");
          }
          const sevStr = p && p.by_severity
            ? Object.entries(p.by_severity).filter(([, v]) => v > 0)
                .sort((a, b) => b[1] - a[1])
                .map(([k, v]) => k + ": " + v).join(", ")
            : "";
          const hasAny = n > 0 || intelN > 0 || ghsaN > 0;
          const tip = hasAny
            ? key + " - " + n.toLocaleString() + (sevStr ? " (" + sevStr + ")" : "")
              + " · Intel: " + intelN.toLocaleString()
              + " · GitHub: " + ghsaN.toLocaleString()
            : key + " - 0";
          cell.dataset.tip = tip;
          if (n > 0) {
            cell.classList.add("clickable");
            cell.tabIndex = 0;
            cell.setAttribute("role", "link");
            cell.setAttribute("aria-label", tip);
            const openDay = () => {
              location.href = "/matches?detected_date=" + encodeURIComponent(key) + "&status=";
            };
            cell.addEventListener("click", openDay);
            cell.addEventListener("keydown", (ev) => {
              if (ev.key === "Enter" || ev.key === " ") {
                ev.preventDefault();
                openDay();
              }
            });
          }
        }
        monthGrid.appendChild(cell);
      }
      cur.setDate(cur.getDate() + 7);
    }
    gridsRow.appendChild(monthGrid);
  }

  main.appendChild(labelsRow);
  main.appendChild(gridsRow);
  wrap.appendChild(main);
}

function _initYearSelector() {
  const sel = document.getElementById("timeline-year");
  if (!sel) return null;
  const thisYear = new Date().getFullYear();
  const minYear = Math.max(MIN_TOOL_YEAR, thisYear - HEATMAP_YEARS_BACK);
  sel.replaceChildren();
  for (let y = thisYear; y >= minYear; y--) {
    const opt = document.createElement("option");
    opt.value = String(y);
    opt.textContent = String(y);
    sel.appendChild(opt);
  }
  sel.value = String(thisYear);
  return thisYear;
}

function _renderCVEPublishChart(data) {
  if (!data || !data.length) return;

  const isDark = document.documentElement.getAttribute("data-theme") === "dark";
  const cs = getComputedStyle(document.documentElement);
  const gridColor = isDark ? "rgba(255,255,255,0.08)" : "rgba(0,0,0,0.06)";
  const tickColor = isDark ? "#98989d" : "#6e6e73";

  const sevColors = {
    CRITICAL: cs.getPropertyValue("--sev-critical").trim(),
    HIGH:     cs.getPropertyValue("--sev-high").trim(),
    MEDIUM:   cs.getPropertyValue("--sev-medium").trim(),
    LOW:      cs.getPropertyValue("--sev-low").trim(),
  };

  const months = [...new Set(data.map(r => r.month))].sort();

  const bySev = {};
  for (const r of data) {
    if (!bySev[r.severity]) bySev[r.severity] = {};
    bySev[r.severity][r.month] = r.count;
  }

  const datasets = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    .filter(s => bySev[s])
    .map(s => ({
      label: s,
      data: months.map(m => bySev[s]?.[m] || 0),
      borderColor: sevColors[s],
      backgroundColor: sevColors[s] + "cc",
      borderWidth: 0,
      borderRadius: 2,
      borderSkipped: false,
    }));

  const maxStackedVal = Math.max(
    ...months.map(m => datasets.reduce((sum, ds) => sum + (ds.data[months.indexOf(m)] || 0), 0)),
    1,
  );
  const chartH = Math.min(220, Math.max(120, Math.round(Math.sqrt(maxStackedVal) * 10 + 80)));
  const wrap = document.getElementById("cve-publish-wrap");
  if (wrap) {
    wrap.style.width  = "";
    wrap.style.height = chartH + "px";
  }

  const ctx = document.getElementById("chart-cve-publish")?.getContext("2d");
  if (!ctx || typeof Chart === "undefined") return;
  if (_cvePublishChart) _cvePublishChart.destroy();
  _cvePublishChart = new Chart(ctx, {
    type: "bar",
    data: { labels: months, datasets: datasets.map(d => ({ ...d, stack: "cve" })) },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      animation: { duration: 220 },
      interaction: { mode: "index", intersect: false },
      plugins: {
        legend: {
          display: true, position: "top",
          labels: { font: { size: 10 }, padding: 10, boxWidth: 10, color: tickColor },
        },
        tooltip: { mode: "index", intersect: false },
      },
      scales: {
        x: {
          stacked: true,
          ticks: { maxRotation: 45, font: { size: 9 }, color: tickColor, maxTicksLimit: 24 },
          grid: { display: false },
        },
        y: {
          stacked: true,
          beginAtZero: true,
          ticks: { precision: 0, font: { size: 10 }, color: tickColor },
          grid: { color: gridColor },
        },
      },
    },
  });
}

async function loadCVEPublishTimeline() {
  const res = await api("/api/dashboard/cve-publish-timeline");
  if (!res.ok) return;
  const data = await res.json();
  _cvePublishData = data;
  _renderCVEPublishChart(data);
}

async function loadIntelStats() {
  // Dashboard Intel chip reflects only CVEs matching the user's watchlist
  // keyword pills on /news.
  const res = await api("/api/dashboard/watchlist-summary");
  if (!res.ok) return;
  const d = await res.json();
  _populateIntelChip(d);
}

async function loadNewKEVHits() {
  const body = document.getElementById("new-kev-body");
  if (!body) return;
  const res = await api("/api/dashboard/new-kev-hits");
  if (!res.ok) return;
  const hits = await res.json();
  body.replaceChildren();
  if (!hits.length) {
    window.renderEmptyState(body, {
      icon: "shield",
      title: "No new KEV hits",
      sub: "No CISA-tracked actively-exploited CVEs have matched your fleet in the last 7 days.",
    });
    return;
  }
  for (const h of hits) {
    const item = document.createElement("a");
    item.href = "#";
    item.dataset.cve = h.cve_id;
    item.className = "d-flex justify-content-between align-items-start py-2 border-bottom text-decoration-none";
    item.style.cssText = "color:inherit;padding-left:0.75rem;padding-right:0.75rem";
    item.addEventListener("mouseover", () => { item.style.background = "var(--accent-muted)"; });
    item.addEventListener("mouseout",  () => { item.style.background = ""; });

    const left = document.createElement("div");
    left.style.minWidth = "0";
    const head = document.createElement("div");
    head.className = "d-flex align-items-center gap-1";
    const kev = document.createElement("span");
    kev.className = "badge kev-badge";
    kev.textContent = "KEV";
    const cveSpan = document.createElement("span");
    cveSpan.style.cssText = "font-size:var(--text-sm);font-weight:600";
    cveSpan.textContent = h.cve_id;
    head.appendChild(kev);
    head.appendChild(cveSpan);
    left.appendChild(head);

    const meta = document.createElement("div");
    meta.className = "text-muted";
    meta.style.cssText = "font-size:var(--text-xs);line-height:1.3;margin-top:1px";
    const desc = h.description
      ? (h.description.length > 72 ? h.description.slice(0, 72) + "…" : h.description)
      : "";
    meta.textContent = h.asset_count + " asset(s) · " + desc;
    left.appendChild(meta);

    const right = document.createElement("div");
    right.className = "flex-shrink-0 ms-2 mt-1 text-end";
    // severityBadge() is a global helper used across pages
    if (typeof severityBadge === "function" && h.severity) {
      right.innerHTML = severityBadge(h.severity);
    } else {
      const s = document.createElement("span");
      s.className = "text-muted small";
      s.textContent = h.severity || "—";
      right.appendChild(s);
    }

    item.appendChild(left);
    item.appendChild(right);
    body.appendChild(item);
  }
}

async function loadJobHealth() {
  const tbody = document.querySelector("#job-health-table tbody");
  if (!tbody) return;
  const res = await api("/api/dashboard/job-health");
  if (!res.ok) return;
  const rows = await res.json();
  tbody.replaceChildren();
  if (!rows.length) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 5;
    td.className = "text-muted text-center py-3 text-sm";
    td.textContent = "No jobs tracked.";
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }
  const admin = _isAdmin();
  let anyRunning = false;
  for (const r of rows) {
    const tr = document.createElement("tr");
    const isRunning = r.status === "running";
    if (isRunning) anyRunning = true;

    const nameTd = document.createElement("td");
    nameTd.className = "font-monospace text-sm";
    nameTd.textContent = r.job_name;
    if (r.error) nameTd.setAttribute("data-tooltip", r.error);
    tr.appendChild(nameTd);

    const statusTd = document.createElement("td");
    if (r.status) {
      const badge = document.createElement("span");
      badge.className = "badge " + _jobStatusBadgeClass(r.status);
      if (isRunning) {
        const dot = document.createElement("span");
        dot.className = "job-pulse-dot";
        badge.appendChild(dot);
      }
      badge.appendChild(document.createTextNode(r.status));
      statusTd.appendChild(badge);
    } else {
      const dash = document.createElement("span");
      dash.className = "text-muted";
      dash.textContent = "—";
      statusTd.appendChild(dash);
    }
    tr.appendChild(statusTd);

    const itemsTd = document.createElement("td");
    itemsTd.className = "text-end text-sm";
    itemsTd.textContent = r.items_processed != null ? r.items_processed.toLocaleString() : "—";
    tr.appendChild(itemsTd);

    const whenTd = document.createElement("td");
    whenTd.className = "text-end text-sm text-muted";
    if (r.completed_at) {
      whenTd.textContent = window.formatRelativeTime(r.completed_at);
    } else if (r.started_at) {
      whenTd.textContent = window.formatRelativeTime(r.started_at) + " (running)";
    } else {
      whenTd.textContent = "—";
    }
    tr.appendChild(whenTd);

    const actionTd = document.createElement("td");
    actionTd.className = "text-end";
    if (admin && _RERUNNABLE_JOBS.has(r.job_name)) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "job-rerun-btn";
      btn.disabled = isRunning;
      btn.textContent = "↻";
      const tip = isRunning ? r.job_name + " is currently running" : "Run " + r.job_name + " now";
      btn.setAttribute("data-tooltip", tip);
      btn.setAttribute("data-tooltip-placement", "left");
      btn.setAttribute("aria-label", tip);
      btn.addEventListener("click", () => _rerunJob(r.job_name, btn));
      actionTd.appendChild(btn);
    }
    tr.appendChild(actionTd);

    tbody.appendChild(tr);
  }

  if (anyRunning && !_jobHealthPollTimer) {
    _jobHealthPollTimer = setInterval(() => {
      if (!document.hidden) loadJobHealth();
    }, 5000);
  } else if (!anyRunning && _jobHealthPollTimer) {
    clearInterval(_jobHealthPollTimer);
    _jobHealthPollTimer = null;
  }
}

function _jobStatusBadgeClass(status) {
  if (status === "success") return "bg-success";
  if (status === "partial") return "bg-warning text-dark";
  if (status === "failed")  return "bg-danger";
  if (status === "running") return "bg-info";
  return "bg-secondary";
}

document.addEventListener("DOMContentLoaded", () => {
  const initialYear = _initYearSelector();
  Promise.all([
    loadOverview(),
    loadVulnStats(),
    loadIntelStats(),
    loadGHSAStats(),
    loadTrend(),
    loadHeatmap(initialYear),
    loadCVEPublishTimeline(),
    loadJobHealth(),
    loadNewKEVHits(),
  ]);

  const yearEl = document.getElementById("timeline-year");
  if (yearEl) yearEl.addEventListener("change", () => loadHeatmap(parseInt(yearEl.value)));

  // Live re-theme Chart.js whenever Dark / Light mode is toggled
  new MutationObserver(() => {
    if (_cvePublishData) _renderCVEPublishChart(_cvePublishData);
  }).observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });

  initEngineShowcase();

  window._onScanComplete = function() {
    loadOverview();
    loadVulnStats();
    loadIntelStats();
    loadGHSAStats();
    loadTrend();
    loadHeatmap(parseInt(document.getElementById("timeline-year").value));
    loadCVEPublishTimeline();
    loadJobHealth();
    loadNewKEVHits();
  };
});

// ── 3D Manual Scan Pipeline (sequential 8-step S-curve isometric flow) ─────
// Matches backend/app/jobs/scan_now.py :: manual_scan() step-by-step:
//   Zone 0 (Ingest):        01 Fetch NVD CVEs → 02 Watchlist CVEs → 03 New-Asset CPEs
//   Zone 1 (Enrich):        04 Refresh CISA KEV → 05 Refresh EPSS Scores → 06 GitHub Advisories
//   Zone 2 (Match & Prune): 07 Asset Match Scan → 08 Cleanup Outdated CVEs
const _MANUAL_SCAN_STEPS = [
  { num: "01", id: "cve_fetch",       name: "Fetch NVD CVEs",        zone: 0, pos: [17, 15] },
  { num: "02", id: "watchlist_fetch", name: "Watchlist CVEs",        zone: 0, pos: [17, 36] },
  { num: "03", id: "new_assets",      name: "New-Asset CPEs",        zone: 0, pos: [17, 57] },
  { num: "04", id: "kev_refresh",     name: "Refresh CISA KEV",      zone: 1, pos: [57, 57] },
  { num: "05", id: "epss_refresh",    name: "Refresh EPSS Scores",   zone: 1, pos: [57, 36] },
  { num: "06", id: "ghsa_fetch",      name: "GitHub Advisories",     zone: 1, pos: [57, 15] },
  { num: "07", id: "match_scan",      name: "Asset Match Scan",      zone: 2, pos: [98, 24] },
  { num: "08", id: "cleanup",         name: "Cleanup Outdated CVEs", zone: 2, pos: [98, 52] },
];

const _CW_ZONES = [
  { name: "01–03 · Ingest",        box: [4, 6, 28, 60] },
  { name: "04–06 · Enrich",        box: [44, 6, 28, 60] },
  { name: "07–08 · Match & Prune", box: [84, 12, 32, 50] },
];

// Strictly sequential chain: Step 1 → 2 → 3 → 4 → 5 → 6 → 7 → 8
const _CW_CHAIN_EDGES = [
  [0, 1],
  [1, 2],
  [2, 3],
  [3, 4],
  [4, 5],
  [5, 6],
  [6, 7],
];

function initEngineShowcase() {
  const root = document.getElementById("kr-engine-showcase");
  if (!root) return;

  const railList = document.getElementById("cw-rail-list");
  const pauseBtn = document.getElementById("cw-pause-btn");
  const pauseIcon = document.getElementById("cw-pause-icon");
  const plate = document.getElementById("cw-plate");
  const baseCanvas = document.getElementById("cw-canvas-base");
  const fgCanvas = document.getElementById("cw-canvas-fg");
  const labelsWrap = document.getElementById("cw-labels");
  const countEl = document.getElementById("cw-chrome-count");
  const jobEl = document.getElementById("cw-chrome-job");
  const readoutEl = document.getElementById("cw-readout");

  const baseCtx = baseCanvas.getContext("2d");
  const fgCtx = fgCanvas.getContext("2d");

  const N = _MANUAL_SCAN_STEPS.length;
  const clamp01 = (v) => (v < 0 ? 0 : v > 1 ? 1 : v);
  const lerp = (a, b, t) => a + (b - a) * t;
  const easeInOut = (t) => {
    const x = clamp01(t);
    return x < 0.5 ? 4 * x * x * x : 1 - Math.pow(-2 * x + 2, 3) / 2;
  };

  // Continuous timeline `cursor` in [0, N): integer part = active step index,
  // fractional part = smooth transition progress toward the next step.
  let cursor = 0;
  let manualTarget = null;
  let liveScanStep = null;
  let lastShownIdx = -1;
  let paused = false;
  let inView = true;
  let dpr = 1;
  let width = 0;
  let height = 0;
  let clockSec = 0;

  const zoneWeights = [1, 0, 0];
  const nodeLifts = new Float32Array(N);
  let camFocusX = _MANUAL_SCAN_STEPS[0].pos[0];
  let camFocusY = _MANUAL_SCAN_STEPS[0].pos[1];

  // Build rail buttons
  railList.replaceChildren();
  const railBtns = _MANUAL_SCAN_STEPS.map((st, idx) => {
    const li = document.createElement("li");
    const btn = document.createElement("button");
    btn.type = "button";
    btn.innerHTML = `
      <span class="cw-rail-square" aria-hidden="true"></span>
      <span class="cw-rail-index">${st.num}</span>
      <span class="cw-rail-name">${window.escapeHtml(st.name)}</span>
    `;
    btn.addEventListener("click", () => {
      manualTarget = idx;
      syncRailUI(idx);
    });
    li.appendChild(btn);
    railList.appendChild(li);
    return btn;
  });

  // Build floating 3D labels
  labelsWrap.replaceChildren();
  const zoneEls = _CW_ZONES.map((z) => {
    const el = document.createElement("span");
    el.className = "cw-label is-zone";
    el.innerHTML = `<i></i>${window.escapeHtml(z.name)}`;
    labelsWrap.appendChild(el);
    return el;
  });

  const nodeEls = _MANUAL_SCAN_STEPS.map((st) => {
    const el = document.createElement("span");
    el.className = "cw-label is-node";
    el.innerHTML = `<b>${st.num}</b>${window.escapeHtml(st.name)}`;
    labelsWrap.appendChild(el);
    return el;
  });

  function syncRailUI(activeIdx, liveMsg) {
    if (activeIdx === lastShownIdx && !liveMsg) return;
    lastShownIdx = activeIdx;
    const st = _MANUAL_SCAN_STEPS[activeIdx];
    const nextSt = _MANUAL_SCAN_STEPS[(activeIdx + 1) % N];
    railBtns.forEach((btn, i) => {
      if (i === activeIdx) btn.setAttribute("aria-current", "step");
      else btn.removeAttribute("aria-current");
      btn.dataset.done = i < activeIdx ? "true" : "false";
    });
    nodeEls.forEach((el, i) => {
      el.dataset.active = i === activeIdx ? "true" : "false";
      el.dataset.done = i < activeIdx ? "true" : "false";
    });
    countEl.innerHTML = `// ${st.num} <span>/ 08</span>`;
    jobEl.textContent = liveScanStep !== null
      ? `LIVE · manual_scan :: ${st.id}`
      : `manual_scan :: ${st.id}`;
    const flowText = liveMsg
      ? window.escapeHtml(liveMsg)
      : activeIdx < N - 1
        ? `${window.escapeHtml(st.name)} → ${window.escapeHtml(nextSt.name)}`
        : `${window.escapeHtml(st.name)} ↺`;
    readoutEl.innerHTML = `<span>Step <b>${activeIdx + 1}/8</b></span><span><b>${flowText}</b></span>`;
  }

  function syncPauseBtn() {
    pauseBtn.setAttribute("aria-pressed", paused ? "true" : "false");
    pauseIcon.innerHTML = paused
      ? '<path d="M2 1.5L8.5 5 2 8.5V1.5Z" fill="currentColor"></path>'
      : '<rect x="1.5" y="1.5" width="2.4" height="7" fill="currentColor"></rect><rect x="6.1" y="1.5" width="2.4" height="7" fill="currentColor"></rect>';
  }

  pauseBtn.addEventListener("click", () => {
    paused = !paused;
    syncPauseBtn();
  });

  // Sync with live Scan Now job when running
  window._onScanProgress = function ({ running, stepIdx, rawMsg }) {
    if (running && stepIdx !== null) {
      liveScanStep = stepIdx;
      lastShownIdx = -1;
      syncRailUI(stepIdx, rawMsg);
    } else if (!running) {
      liveScanStep = null;
      lastShownIdx = -1;
    }
  };

  function resize() {
    width = plate.clientWidth;
    height = plate.clientHeight;
    if (!width || !height) return;
    dpr = Math.max(1, Math.min(2, window.devicePixelRatio || 1));
    for (const c of [baseCanvas, fgCanvas]) {
      c.width = Math.round(width * dpr);
      c.height = Math.round(height * dpr);
    }
    drawScene();
  }

  function makeProjector() {
    const W = 122;
    const H = 72;
    // Gentle 3D camera yaw & pitch oscillation + active-node camera tracking
    const theta = -0.26 + Math.sin(clockSec * 0.7) * 0.028;
    const cosT = Math.cos(theta);
    const sinT = Math.sin(theta);
    const squash = 0.67 + Math.cos(clockSec * 0.55) * 0.02;
    const lift = 0.92;

    let minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
    for (const [gx, gy] of [[0, 0], [W, 0], [0, H], [W, H]]) {
      const rx = (gx - W / 2) * cosT - (gy - H / 2) * sinT;
      const ry = ((gx - W / 2) * sinT + (gy - H / 2) * cosT) * squash;
      minX = Math.min(minX, rx);
      maxX = Math.max(maxX, rx);
      minY = Math.min(minY, ry - 6 * lift);
      maxY = Math.max(maxY, ry);
    }
    const padX = 42;
    const padTop = 52;
    const padBot = 46;
    const scale = Math.min(
      (width - padX * 2) / (maxX - minX),
      (height - padTop - padBot) / (maxY - minY)
    );
    // Subtle 3D camera pan toward the currently active step
    const panX = (W / 2 - camFocusX) * 0.08 * scale;
    const panY = (H / 2 - camFocusY) * 0.06 * scale;
    const ox = padX + (width - padX * 2) / 2 - ((minX + maxX) / 2) * scale + panX;
    const oy = padTop + (height - padTop - padBot) / 2 - ((minY + maxY) / 2) * scale + panY;

    return {
      W,
      H,
      scale,
      project(x, y, z = 0) {
        const cx = x - W / 2;
        const cy = y - H / 2;
        return [
          ox + (cx * cosT - cy * sinT) * scale,
          oy + ((cx * sinT + cy * cosT) * squash - z * lift) * scale,
        ];
      },
    };
  }

  function strokePoly(ctx, pts) {
    if (!pts.length) return;
    ctx.moveTo(pts[0][0], pts[0][1]);
    for (let i = 1; i < pts.length; i++) {
      ctx.lineTo(pts[i][0], pts[i][1]);
    }
  }

  function strokePartialPoly(ctx, pts, progress) {
    const p = clamp01(progress);
    if (p <= 0 || pts.length < 2) return pts[0] || [0, 0];
    let totalLen = 0;
    const segLens = [];
    for (let i = 1; i < pts.length; i++) {
      const len = Math.hypot(pts[i][0] - pts[i - 1][0], pts[i][1] - pts[i - 1][1]);
      segLens.push(len);
      totalLen += len;
    }
    let rem = totalLen * p;
    let tip = pts[0];
    ctx.moveTo(pts[0][0], pts[0][1]);
    for (let i = 1; i < pts.length && rem > 0; i++) {
      const seg = segLens[i - 1] || 1;
      const t = Math.min(1, rem / seg);
      tip = [lerp(pts[i - 1][0], pts[i][0], t), lerp(pts[i - 1][1], pts[i][1], t)];
      ctx.lineTo(tip[0], tip[1]);
      rem -= seg;
    }
    return tip;
  }

  function pointAlongPoly(pts, progress) {
    const p = clamp01(progress);
    if (!pts.length) return [0, 0];
    const idx = p * (pts.length - 1);
    const i = Math.min(pts.length - 2, Math.floor(idx));
    const f = idx - i;
    return [lerp(pts[i][0], pts[i + 1][0], f), lerp(pts[i][1], pts[i + 1][1], f)];
  }

  function orthogonalRoute(x1, y1, x2, y2, K) {
    if (Math.abs(x1 - x2) < 0.5 || Math.abs(y1 - y2) < 0.5) {
      return [K(x1, y1, 0), K(x2, y2, 0)];
    }
    const mx = (x1 + x2) / 2;
    return [K(x1, y1, 0), K(mx, y1, 0), K(mx, y2, 0), K(x2, y2, 0)];
  }

  function drawScene() {
    if (!width || !height) return;
    const isDark = document.documentElement.getAttribute("data-theme") === "dark";
    const lineRgb = isDark ? "235,238,245" : "30,41,59";
    const accentRgb = isDark ? "249,115,22" : "234,88,12";
    const greenRgb = "16,185,129";
    const nodeFill = isDark ? "#0d1117" : "#ffffff";
    const rgba = (rgb, a) => `rgba(${rgb},${clamp01(a).toFixed(3)})`;

    for (const ctx of [baseCtx, fgCtx]) {
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, width, height);
      ctx.lineWidth = 1;
    }

    const activeIdx = Math.min(N - 1, Math.floor(cursor));
    const stepFrac = clamp01(cursor - activeIdx);
    const proj = makeProjector();
    const K = proj.project;

    // 1. Isometric floor grid + crosshairs
    baseCtx.beginPath();
    for (let x = -8; x <= proj.W + 8; x += 8) {
      strokePoly(baseCtx, [K(x, -6), K(x, proj.H + 6)]);
    }
    for (let y = -6; y <= proj.H + 6; y += 8) {
      strokePoly(baseCtx, [K(-8, y), K(proj.W + 8, y)]);
    }
    baseCtx.strokeStyle = rgba(lineRgb, isDark ? 0.05 : 0.055);
    baseCtx.stroke();

    baseCtx.beginPath();
    for (let x = 0; x <= proj.W; x += 32) {
      for (let y = 0; y <= proj.H; y += 32) {
        const [px, py] = K(x, y);
        baseCtx.moveTo(px - 3, py);
        baseCtx.lineTo(px + 3, py);
        baseCtx.moveTo(px, py - 3);
        baseCtx.lineTo(px, py + 3);
      }
    }
    baseCtx.strokeStyle = rgba(lineRgb, isDark ? 0.16 : 0.18);
    baseCtx.stroke();

    // 2. Smoothly extruded 3D Zone Enclosures
    _CW_ZONES.forEach((z, zIdx) => {
      const [zx, zy, zw, zh] = z.box;
      const w = zoneWeights[zIdx];
      const zHeight = lerp(3.0, 5.4, w);
      const corners = [[zx, zy], [zx + zw, zy], [zx + zw, zy + zh], [zx, zy + zh], [zx, zy]];
      const floorPts = corners.map(([x, y]) => K(x, y, 0));
      const roofPts = corners.map(([x, y]) => K(x, y, zHeight));

      baseCtx.beginPath();
      strokePoly(baseCtx, floorPts);
      baseCtx.fillStyle = w > 0.05
        ? rgba(accentRgb, lerp(0.015, isDark ? 0.065 : 0.05, w))
        : rgba(lineRgb, isDark ? 0.018 : 0.015);
      baseCtx.fill();

      baseCtx.beginPath();
      strokePoly(baseCtx, floorPts);
      baseCtx.strokeStyle = w > 0.05
        ? rgba(accentRgb, lerp(0.22, 0.6, w))
        : rgba(lineRgb, 0.22);
      baseCtx.stroke();

      baseCtx.beginPath();
      for (let i = 0; i < 4; i++) {
        strokePoly(baseCtx, [floorPts[i], roofPts[i]]);
      }
      baseCtx.strokeStyle = w > 0.05
        ? rgba(accentRgb, lerp(0.14, 0.38, w))
        : rgba(lineRgb, 0.14);
      baseCtx.stroke();

      baseCtx.beginPath();
      baseCtx.setLineDash([3, 4]);
      strokePoly(baseCtx, roofPts);
      baseCtx.strokeStyle = w > 0.05
        ? rgba(accentRgb, lerp(0.18, 0.5, w))
        : rgba(lineRgb, 0.18);
      baseCtx.stroke();
      baseCtx.setLineDash([]);

      const [lx, ly] = K(zx, zy + zh, 0);
      zoneEls[zIdx].style.transform = `translate3d(${(lx + 4).toFixed(1)}px,${(ly + 8).toFixed(1)}px,0)`;
    });

    // 3. Floor circuit traces along the sequential chain (01 → 02 → ... → 08)
    baseCtx.beginPath();
    _CW_CHAIN_EDGES.forEach(([fromIdx, toIdx]) => {
      const [x1, y1] = _MANUAL_SCAN_STEPS[fromIdx].pos;
      const [x2, y2] = _MANUAL_SCAN_STEPS[toIdx].pos;
      strokePoly(baseCtx, orthogonalRoute(x1, y1, x2, y2, K));
    });
    baseCtx.strokeStyle = rgba(lineRgb, isDark ? 0.22 : 0.18);
    baseCtx.stroke();

    // 4. Sequential 3D Parabolic Arcs & Smoothly Traveling Packets
    const travelProgress = easeInOut(stepFrac);

    _CW_CHAIN_EDGES.forEach(([fromIdx, toIdx]) => {
      const isDoneEdge = toIdx <= activeIdx;
      const isActiveEdge = fromIdx === activeIdx;
      if (!isDoneEdge && !isActiveEdge) return;

      const [x1, y1] = _MANUAL_SCAN_STEPS[fromIdx].pos;
      const [x2, y2] = _MANUAL_SCAN_STEPS[toIdx].pos;
      const z1 = nodeLifts[fromIdx];
      const z2 = nodeLifts[toIdx];
      const dist = Math.hypot(x2 - x1, y2 - y1);
      const arcPeak = 4.4 + dist * 0.12;
      const segs = 24;
      const arcPts = [];
      for (let s = 0; s <= segs; s++) {
        const u = s / segs;
        const z = lerp(z1, z2, u) + 4 * arcPeak * u * (1 - u);
        arcPts.push(K(lerp(x1, x2, u), lerp(y1, y2, u), z));
      }

      if (isDoneEdge) {
        fgCtx.beginPath();
        strokePoly(fgCtx, arcPts);
        fgCtx.strokeStyle = rgba(greenRgb, 0.58);
        fgCtx.lineWidth = 1.25;
        fgCtx.stroke();
        fgCtx.lineWidth = 1;

        // Subtle continuous flow pulse along completed edges
        const flowU = (clockSec * 0.65 + fromIdx * 0.19) % 1;
        const [fx, fy] = pointAlongPoly(arcPts, flowU);
        fgCtx.fillStyle = rgba(greenRgb, 0.75);
        fgCtx.fillRect(fx - 1.8, fy - 1.8, 3.6, 3.6);
      } else if (isActiveEdge) {
        const p = liveScanStep !== null ? ((clockSec * 0.9) % 1) : Math.max(0.04, travelProgress);
        fgCtx.beginPath();
        const [tx, ty] = strokePartialPoly(fgCtx, arcPts, p);
        fgCtx.strokeStyle = rgba(accentRgb, 0.94);
        fgCtx.lineWidth = 1.8;
        fgCtx.stroke();
        fgCtx.lineWidth = 1;

        // Glowing packet riding the tip of the 3D arc from Step i -> Step i+1
        fgCtx.fillStyle = rgba(accentRgb, 1);
        fgCtx.fillRect(tx - 3, ty - 3, 6, 6);
        fgCtx.strokeStyle = rgba(accentRgb, 0.4);
        fgCtx.strokeRect(tx - 6, ty - 6, 12, 12);
      }
    });

    // 5. 3D Nodes & Floating Labels
    _MANUAL_SCAN_STEPS.forEach((st, idx) => {
      const [nx, ny] = st.pos;
      const isAct = idx === activeIdx;
      const isDone = idx < activeIdx;
      const zLift = nodeLifts[idx];
      const [px, py] = K(nx, ny, zLift);
      const [gx, gy] = K(nx, ny, 0);

      if (zLift > 0.08) {
        fgCtx.beginPath();
        fgCtx.moveTo(gx, gy);
        fgCtx.lineTo(px, py);
        fgCtx.strokeStyle = isAct ? rgba(accentRgb, 0.78) : rgba(greenRgb, 0.45);
        fgCtx.stroke();
      }

      if (isAct) {
        const ringSweep = liveScanStep !== null ? 0.75 : Math.max(0.15, easeInOut(stepFrac));
        const startAng = -Math.PI / 2 + clockSec * 1.6;
        fgCtx.beginPath();
        fgCtx.arc(px, py, 14, startAng, startAng + Math.PI * 2 * ringSweep);
        fgCtx.strokeStyle = rgba(accentRgb, 0.88);
        fgCtx.lineWidth = 1.4;
        fgCtx.stroke();
        fgCtx.lineWidth = 1;
      }

      const sz = lerp(6, 8.5, clamp01(zLift / 2.5));
      fgCtx.fillStyle = nodeFill;
      fgCtx.fillRect(px - sz / 2, py - sz / 2, sz, sz);
      fgCtx.strokeStyle = isAct
        ? rgba(accentRgb, 1)
        : isDone
          ? rgba(greenRgb, 0.88)
          : rgba(lineRgb, 0.5);
      fgCtx.lineWidth = isAct ? 1.6 : 1;
      fgCtx.strokeRect(px - sz / 2 + 0.5, py - sz / 2 + 0.5, sz - 1, sz - 1);
      fgCtx.lineWidth = 1;

      if (isAct || isDone) {
        fgCtx.fillStyle = isAct ? rgba(accentRgb, 1) : rgba(greenRgb, 0.9);
        fgCtx.fillRect(px - 2, py - 2, 4, 4);
      }

      const labelEl = nodeEls[idx];
      labelEl.style.transform = `translate3d(${(px + 10).toFixed(1)}px,${(py - 9).toFixed(1)}px,0)`;
    });
  }

  let lastTime = performance.now();
  const STEP_DURATION_MS = 1900;

  function tick(now) {
    const dt = Math.min(80, now - lastTime);
    lastTime = now;

    if (inView && !document.hidden) {
      if (!paused) {
        clockSec += dt / 1000;
      }
      if (liveScanStep !== null) {
        const diff = liveScanStep - cursor;
        cursor += diff * (1 - Math.exp(-dt * 0.012));
      } else if (manualTarget !== null) {
        const diff = manualTarget + 0.02 - cursor;
        if (Math.abs(diff) < 0.02) {
          cursor = manualTarget + 0.02;
          manualTarget = null;
        } else {
          cursor += diff * (1 - Math.exp(-dt * 0.015));
        }
      } else if (!paused) {
        cursor = (cursor + dt / STEP_DURATION_MS) % N;
      }

      const activeIdx = Math.min(N - 1, Math.floor(cursor));
      syncRailUI(activeIdx);

      // Smoothly interpolate 3D camera focus, zone weights & node Z-lifts
      const [targetX, targetY] = _MANUAL_SCAN_STEPS[activeIdx].pos;
      camFocusX += (targetX - camFocusX) * (1 - Math.exp(-dt * 0.008));
      camFocusY += (targetY - camFocusY) * (1 - Math.exp(-dt * 0.008));

      const activeZone = _MANUAL_SCAN_STEPS[activeIdx].zone;
      for (let z = 0; z < _CW_ZONES.length; z++) {
        const targetW = z === activeZone ? 1 : 0;
        zoneWeights[z] += (targetW - zoneWeights[z]) * (1 - Math.exp(-dt * 0.012));
      }
      for (let i = 0; i < N; i++) {
        const targetLift = i === activeIdx ? 2.5 : i < activeIdx ? 0.6 : 0;
        nodeLifts[i] += (targetLift - nodeLifts[i]) * (1 - Math.exp(-dt * 0.014));
      }

      drawScene();
    }
    requestAnimationFrame(tick);
  }

  if ("ResizeObserver" in window) {
    new ResizeObserver(resize).observe(plate);
  } else {
    window.addEventListener("resize", resize);
  }

  if ("IntersectionObserver" in window) {
    new IntersectionObserver(([entry]) => {
      inView = entry.isIntersecting;
    }, { threshold: 0.15 }).observe(root);
  }

  new MutationObserver(drawScene).observe(document.documentElement, {
    attributes: true,
    attributeFilter: ["data-theme"],
  });

  syncRailUI(0);
  syncPauseBtn();
  resize();
  requestAnimationFrame(tick);
}
