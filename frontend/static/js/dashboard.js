// Dashboard data loading. Scan Now lives in app.js (navbar, global).

let _cvePublishChart = null;
const _kpiPrev = {};
const HEATMAP_YEARS_BACK = 1;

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
  _setKpi("kpi-vuln-new", d.new_this_window);

  // Label the New tile with the configured window so it reads honestly
  // ("New (7d)" vs "New (24h)") without a follow-up question. Days when
  // >= 24h, hours otherwise.
  const lbl = document.getElementById("kpi-vuln-new-label");
  if (lbl && d.new_window_hours != null) {
    const h = d.new_window_hours;
    lbl.textContent = h >= 24 ? "New (" + Math.round(h / 24) + "d)" : "New (" + h + "h)";
  }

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

// Intel chip is sourced from the watchlist-summary endpoint (same data
// that powers the Watchlist hits card below) — operator only cares about
// what their watchlist matches, not the full intel cache. The card render
// already calls /api/dashboard/watchlist-summary, so loadIntelStats
// reuses that fetch via _populateIntelChip below.
function _populateIntelChip(d) {
  _setKpi("kpi-intel-total",    d.total || 0);
  _setKpi("kpi-intel-critical", d.critical || 0);
  _setKpi("kpi-intel-high",     d.high || 0);
  _setKpi("kpi-intel-medium",   d.medium || 0);
  _setKpi("kpi-intel-low",      d.low || 0);
  _setKpi("kpi-intel-kev",      d.kev || 0);
}

async function loadGHSAStats() {
  // /api/github/stats with no params returns all-time GHSA cache stats —
  // matches the GitHub-page default view.
  const res = await api("/api/github/stats");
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
  const orig = btn.textContent;
  btn.textContent = "Queuing…";
  try {
    const res = await window.api("/api/jobs/run/" + encodeURIComponent(jobName), { method: "POST" });
    if (res.ok) {
      window.toast(jobName + " queued — check Jobs page for status", "success");
      // Refresh overview after a beat — the banner should clear once the
      // queued run succeeds.
      setTimeout(() => loadOverview(), 1500);
    } else {
      const d = await res.json().catch(() => ({}));
      window.toast(d.detail || ("Failed to queue " + jobName), "danger");
      btn.disabled = false; btn.textContent = orig;
    }
  } catch (e) {
    window.toast("Network error queuing " + jobName, "danger");
    btn.disabled = false; btn.textContent = orig;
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

// ── 7d-vs-prev-7d trend (always reflects "now") ────────────────────────────
async function loadTrend() {
  const res = await api("/api/dashboard/timeline?days=14");
  if (!res.ok) return;
  const points = await res.json();
  const now = Date.now();
  const ms7 = 7 * 86400000;
  let last7 = 0, prev7 = 0;
  for (const p of points) {
    const age = now - new Date(p.date).getTime();
    if (age <= ms7)       last7 += p.count;
    else if (age <= 2 * ms7) prev7 += p.count;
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

async function loadHeatmap(year) {
  const wrap = document.getElementById("heatmap-timeline");
  if (!wrap) return;

  const res = await api("/api/dashboard/timeline?year=" + year);
  if (!res.ok) return;
  const points = await res.json();
  const byDate = {};
  let maxCount = 0;
  for (const p of points) {
    const key = (p.date || "").slice(0, 10);
    byDate[key] = p;
    if (p.count > maxCount) maxCount = p.count;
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
          const n = p ? p.count : 0;
          const t = _tier(n, maxCount);
          if (t > 0) cell.classList.add("tier-" + t);
          const sevStr = p && p.by_severity
            ? Object.entries(p.by_severity).filter(([, v]) => v > 0)
                .sort((a, b) => b[1] - a[1])
                .map(([k, v]) => k + ": " + v).join(", ")
            : "";
          cell.title = key + " - " + n + (sevStr ? "  (" + sevStr + ")" : "");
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
  sel.replaceChildren();
  for (let y = thisYear; y >= thisYear - HEATMAP_YEARS_BACK; y--) {
    const opt = document.createElement("option");
    opt.value = String(y);
    opt.textContent = String(y);
    sel.appendChild(opt);
  }
  sel.value = String(thisYear);
  return thisYear;
}

async function loadCVEPublishTimeline() {
  const res = await api("/api/dashboard/cve-publish-timeline");
  if (!res.ok) return;
  const data = await res.json();
  if (!data.length) return;

  const isDark = document.documentElement.getAttribute("data-theme") === "dark";
  const cs = getComputedStyle(document.documentElement);
  const gridColor = isDark ? "rgba(255,255,255,0.07)" : "rgba(0,0,0,0.06)";
  const tickColor = isDark ? "#636366" : "#8e8e93";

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

  // Let Chart.js handle responsive sizing — no more manual width math or
  // horizontal scroll. The wrapper height grows with peak value so charts
  // for sparse periods don't render as a single thick bar.
  const maxStackedVal = Math.max(
    ...months.map(m => datasets.reduce((sum, ds) => sum + (ds.data[months.indexOf(m)] || 0), 0)),
    1,
  );
  const chartH = Math.min(220, Math.max(120, Math.round(Math.sqrt(maxStackedVal) * 10 + 80)));
  const wrap = document.getElementById("cve-publish-wrap");
  if (wrap) {
    wrap.style.width  = "";  // let CSS handle it
    wrap.style.height = chartH + "px";
  }

  const ctx = document.getElementById("chart-cve-publish")?.getContext("2d");
  if (!ctx) return;
  if (_cvePublishChart) _cvePublishChart.destroy();
  _cvePublishChart = new Chart(ctx, {
    type: "bar",
    data: { labels: months, datasets: datasets.map(d => ({ ...d, stack: "cve" })) },
    options: {
      responsive: true,
      maintainAspectRatio: false,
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

async function loadWatchlistHits() {
  const res = await api("/api/dashboard/watchlist-summary");
  if (!res.ok) return;
  const d = await res.json();
  _populateIntelChip(d);

  const body = document.getElementById("wl-hits-body");
  const placeholder = document.getElementById("wl-hits-placeholder");
  if (!body) return;

  if (!d.keywords.length) {
    window.renderEmptyState(body, {
      icon: "plus",
      title: "No watchlist keywords",
      sub: "Add keywords on the CVE Intel page to start tracking specific products or vendors.",
      cta: { label: "Add keywords", variant: "outline-secondary", href: "/news" },
    });
    return;
  }
  if (d.total === 0) {
    window.renderEmptyState(body, {
      icon: "shield",
      title: "No matches yet",
      sub: "Your watchlist keywords haven't matched any cached CVE in the configured window.",
    });
    return;
  }
  if (placeholder) placeholder.remove();

  const statsDiv = document.createElement("div");
  statsDiv.className = "d-flex gap-3 px-3 py-2 border-bottom";
  statsDiv.innerHTML =
    `<span class="dash-stat-item"><span class="dash-stat-label">Total</span><span class="dash-stat-value">${d.total}</span></span>` +
    `<span class="dash-stat-item"><span class="dash-stat-label stat-critical">Critical</span><span class="dash-stat-value stat-critical">${d.critical}</span></span>` +
    `<span class="dash-stat-item"><span class="dash-stat-label stat-high">High</span><span class="dash-stat-value stat-high">${d.high}</span></span>` +
    `<span class="dash-stat-item"><span class="dash-stat-label stat-kev">KEV</span><span class="dash-stat-value stat-kev">${d.kev}</span></span>`;
  body.appendChild(statsDiv);

  for (const cve of d.recent) {
    const isNew = !!cve.is_new;

    const item = document.createElement("a");
    item.href = "#";
    item.dataset.cve = cve.cve_id;
    item.className = "d-flex justify-content-between align-items-start py-2 border-bottom text-decoration-none";
    item.style.cssText = "color:inherit;position:relative;" + (isNew ? "padding-left:calc(18px + 0.75rem);" : "padding-left:0.75rem;") + "padding-right:0.75rem;";
    item.addEventListener("mouseover", () => { item.style.background = "var(--accent-muted)"; });
    item.addEventListener("mouseout",  () => { item.style.background = ""; });

    const desc = cve.description
      ? (cve.description.length > 72 ? cve.description.slice(0, 72) + "…" : cve.description)
      : "";
    const kevBadge = cve.is_kev ? '<span class="badge kev-badge ms-1">KEV</span>' : "";
    const newStrip = window.newStripHtml(isNew ? "new" : null);
    item.innerHTML =
      newStrip +
      `<div style="min-width:0">` +
        `<div class="d-flex align-items-center gap-1">${kevBadge}<span style="font-size:var(--text-sm);font-weight:600">${cve.cve_id}</span></div>` +
        `<div class="text-muted" style="font-size:var(--text-xs);line-height:1.3;margin-top:1px">${desc}</div>` +
      `</div>` +
      `<div class="flex-shrink-0 ms-2 mt-1">${severityBadge(cve.severity)}</div>`;
    body.appendChild(item);
  }
}

function showDashAssetPopover(btn, assets) {
  document.querySelectorAll(".dash-assets-popover").forEach(el => el.remove());
  const pop = document.createElement("div");
  pop.className = "dash-assets-popover card shadow position-absolute z-3";
  pop.style.cssText = "min-width:260px;max-width:380px;font-size:var(--text-sm);";
  const body = document.createElement("div");
  body.className = "card-body py-2 px-3";
  const title = document.createElement("div");
  title.className = "fw-semibold mb-1 small";
  title.textContent = "Affected assets";
  body.appendChild(title);
  assets.forEach(a => {
    const row = document.createElement("div");
    row.className = "py-1 border-bottom";
    const link = document.createElement("a");
    link.href = "/assets/" + Number(a.id);
    link.className = "text-decoration-none";
    link.textContent = a.label == null ? "" : String(a.label);
    row.appendChild(link);
    body.appendChild(row);
  });
  pop.appendChild(body);
  document.body.appendChild(pop);
  const r = btn.getBoundingClientRect();
  pop.style.top  = (r.bottom + window.scrollY + 4) + "px";
  pop.style.left = (r.left + window.scrollX) + "px";
  const close = (e) => {
    if (!pop.contains(e.target) && e.target !== btn) {
      pop.remove();
      document.removeEventListener("click", close);
    }
  };
  setTimeout(() => document.addEventListener("click", close), 0);
}

function _showTopCveSkeleton() {
  const tbody = document.querySelector("#top-cves-table tbody");
  if (!tbody) return;
  // CVE / Severity / KEV / EPSS / Assets
  const widths = ["110px","56px","30px","52px","46px"];
  tbody.replaceChildren();
  for (let i = 0; i < 5; i++) {
    const tr = document.createElement("tr");
    widths.forEach(w => {
      const td = document.createElement("td");
      const line = document.createElement("div");
      line.className = "skeleton sk-line";
      line.style.width = w;
      td.appendChild(line);
      tr.appendChild(td);
    });
    tbody.appendChild(tr);
  }
}

async function loadTopCVEs() {
  _showTopCveSkeleton();
  const res = await api("/api/dashboard/top-cves?limit=10");
  if (!res.ok) return;
  const rows = await res.json();
  const tbody = document.querySelector("#top-cves-table tbody");
  tbody.replaceChildren();
  const escForAttr = (s) => String(s).replace(/&/g, "&amp;").replace(/'/g, "&#39;")
    .replace(/"/g, "&quot;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  rows.forEach(r => {
    const tr = document.createElement("tr");
    const assetCell = r.asset_count === 1
      ? '<a href="/assets/' + Number(r.assets[0].id) + '">' + window.escapeHtml(r.assets[0].label) + '</a>'
      : '<button class="btn btn-sm btn-outline-secondary py-0 dash-assets-btn" data-assets=\'' + escForAttr(JSON.stringify(r.assets)) + '\'>' + Number(r.asset_count) + ' assets</button>';
    const epss = r.epss_score != null
      ? '<span class="text-muted">' + (r.epss_score * 100).toFixed(2) + '%</span>'
      : '<span class="text-muted">—</span>';
    tr.innerHTML =
      '<td><a href="#" data-cve="' + r.cve_id + '">' + r.cve_id + '</a></td>'
      + '<td>' + severityBadge(r.severity) + '</td>'
      + '<td>' + (r.is_kev ? '<span class="badge kev-badge">KEV</span>' : "") + '</td>'
      + '<td class="text-end">' + epss + '</td>'
      + '<td class="text-end">' + assetCell + '</td>';
    tbody.appendChild(tr);
    const ab = tr.querySelector(".dash-assets-btn");
    if (ab) ab.addEventListener("click", (e) => {
      e.stopPropagation();
      showDashAssetPopover(ab, JSON.parse(ab.dataset.assets));
    });
  });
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
    td.colSpan = 4;
    td.className = "text-muted text-center py-3 text-sm";
    td.textContent = "No jobs tracked.";
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }
  for (const r of rows) {
    const tr = document.createElement("tr");

    const nameTd = document.createElement("td");
    nameTd.className = "font-monospace text-sm";
    nameTd.textContent = r.job_name;
    if (r.error) nameTd.title = r.error;
    tr.appendChild(nameTd);

    const statusTd = document.createElement("td");
    if (r.status) {
      const badge = document.createElement("span");
      badge.className = "badge " + _jobStatusBadgeClass(r.status);
      badge.textContent = r.status;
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

    tbody.appendChild(tr);
  }
}

function _jobStatusBadgeClass(status) {
  if (status === "success") return "bg-success";
  if (status === "failed")  return "bg-danger";
  if (status === "running") return "bg-info";
  return "bg-secondary";
}

document.addEventListener("DOMContentLoaded", () => {
  const initialYear = _initYearSelector();
  Promise.all([
    loadOverview(),
    loadVulnStats(),
    loadGHSAStats(),
    loadTrend(),
    loadHeatmap(initialYear),
    loadCVEPublishTimeline(),
    loadTopCVEs(),
    loadWatchlistHits(),
    loadJobHealth(),
    loadNewKEVHits(),
  ]);

  const yearEl = document.getElementById("timeline-year");
  if (yearEl) yearEl.addEventListener("change", () => loadHeatmap(parseInt(yearEl.value)));

  window._onScanComplete = function() {
    loadOverview();
    loadVulnStats();
    loadGHSAStats();
    loadTopCVEs();
    loadTrend();
    loadHeatmap(parseInt(document.getElementById("timeline-year").value));
    loadWatchlistHits();
    loadJobHealth();
    loadNewKEVHits();
  };
});
