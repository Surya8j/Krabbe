"use strict";

const _state = {
  page: 1,
  pageSize: 50,
  severity: "",
  ecosystem: "",
  q: "",
  since: "",
  watchlistFilter: false,
  watchlistKeywords: [],
};

let _feedSeq = 0;

function _relTime(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (isNaN(d)) return iso;
  const sec = Math.floor((Date.now() - d) / 1000);
  if (sec < 60) return "just now";
  if (sec < 3600) return Math.floor(sec / 60) + "m ago";
  if (sec < 86400) return Math.floor(sec / 3600) + "h ago";
  if (sec < 86400 * 30) return Math.floor(sec / 86400) + "d ago";
  return d.toLocaleDateString();
}

function _fmtDate(iso) {
  if (!iso) return "";
  const d = new Date(iso);
  if (isNaN(d)) return iso;
  return d.toISOString().slice(0, 10);
}

function _sevBadge(sev) {
  const span = document.createElement("span");
  const s = (sev || "UNKNOWN").toUpperCase();
  span.className = "badge severity-" + s;
  span.textContent = s.charAt(0) + s.slice(1).toLowerCase();
  return span;
}

function _affectedTags(affected) {
  const wrap = document.createElement("div");
  wrap.style.cssText = "width:100%;overflow:hidden";
  const MAX_SHOW = 3;
  const items = affected || [];

  function _makeEntry(pkg, hidden) {
    const entry = document.createElement("div");
    entry.style.cssText = "overflow:hidden" + (hidden ? ";display:none" : "");

    const line1 = document.createElement("div");
    line1.style.cssText = "display:flex;align-items:center;gap:4px;overflow:hidden";

    const eco = document.createElement("span");
    eco.className = "badge text-bg-secondary fw-semibold flex-shrink-0";
    eco.style.cssText = "font-size:0.62rem;white-space:nowrap;padding:1px 3px;line-height:1.4";
    eco.textContent = pkg.ecosystem || "?";
    line1.appendChild(eco);

    const name = document.createElement("span");
    name.style.cssText = "font-size:0.72rem;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0";
    name.textContent = pkg.package_name || "";
    name.title = pkg.package_name || "";
    line1.appendChild(name);
    entry.appendChild(line1);

    if (pkg.vulnerable_version_range) {
      const ver = document.createElement("div");
      ver.style.cssText = "font-size:0.67rem;color:var(--text-muted);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;padding-left:2px";
      ver.textContent = pkg.vulnerable_version_range;
      ver.title = pkg.vulnerable_version_range;
      entry.appendChild(ver);
    }
    return entry;
  }

  items.slice(0, MAX_SHOW).forEach(pkg => wrap.appendChild(_makeEntry(pkg, false)));

  if (items.length > MAX_SHOW) {
    const extra = items.length - MAX_SHOW;
    const extraEntries = items.slice(MAX_SHOW).map(pkg => {
      const e = _makeEntry(pkg, true);
      wrap.appendChild(e);
      return e;
    });

    const more = document.createElement("button");
    more.type = "button";
    more.className = "btn btn-link btn-sm p-0 text-muted";
    more.style.cssText = "font-size:0.7rem;display:block";
    more.textContent = "+" + extra + " more";

    let expanded = false;
    more.addEventListener("click", (e) => {
      e.stopPropagation();
      expanded = !expanded;
      extraEntries.forEach(el => { el.style.display = expanded ? "" : "none"; });
      more.textContent = expanded ? "show less" : "+" + extra + " more";
    });
    wrap.appendChild(more);
  }

  return wrap;
}

function _renderTable(items) {
  const tbody = document.getElementById("gh-tbody");
  tbody.replaceChildren();

  if (!items || items.length === 0) {
    window.renderEmptyState(tbody, {
      icon: "search",
      title: "No advisories match your filters",
      sub: "Adjust severity, ecosystem, or the date window. New advisories appear after the next ghsa_fetch run.",
      colspan: 6,
    });
    return;
  }

  const _24hAgo = new Date(Date.now() - 24 * 3600 * 1000);
  const _toUtc = s => s ? new Date(s.endsWith('Z') ? s : s + 'Z') : null;

  items.forEach(item => {
    const tr = document.createElement("tr");

    // GHSA ID — appended with a NEW badge if the advisory was ingested in
    // the last 24h (fetched_at is when ghsa_fetch first wrote this row).
    const tdId = document.createElement("td");
    if (item.html_url) {
      const a = document.createElement("a");
      a.href = item.html_url;
      a.target = "_blank";
      a.rel = "noopener noreferrer";
      a.className = "font-monospace text-xs";
      a.textContent = item.ghsa_id;
      tdId.appendChild(a);
    } else {
      tdId.className = "font-monospace text-xs";
      tdId.textContent = item.ghsa_id;
    }
    const isNew = item.fetched_at && _toUtc(item.fetched_at) > _24hAgo;
    if (isNew) {
      const newBadge = document.createElement("span");
      newBadge.className = "badge badge-new ms-1";
      newBadge.textContent = "NEW";
      tdId.appendChild(newBadge);
    }
    tr.appendChild(tdId);

    // Severity
    const tdSev = document.createElement("td");
    tdSev.appendChild(_sevBadge(item.severity));
    tr.appendChild(tdSev);

    // CVE
    const tdCve = document.createElement("td");
    if (item.cve_id) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn btn-link btn-sm p-0 font-monospace text-xs";
      btn.textContent = item.cve_id;
      btn.addEventListener("click", () => {
        if (typeof window.openCveDetail === "function") {
          window.openCveDetail(item.cve_id);
        }
      });
      tdCve.appendChild(btn);
    } else {
      tdCve.className = "text-muted";
      tdCve.textContent = "—";
    }
    tr.appendChild(tdCve);

    // Summary (bold) + optional description preview (muted, smaller).
    // GHSA summary is short; description is the longer body shown by GitHub
    // on the advisory page. Including a 1-2 line preview matches what the
    // CVE Intel feed does for cve_cache.description.
    const tdSum = document.createElement("td");
    const summary = item.summary || "";
    const description = item.description || "";
    const sumLine = document.createElement("div");
    sumLine.style.cssText = "font-weight:500";
    sumLine.textContent = summary.length > 110 ? summary.slice(0, 110) + "…" : summary;
    tdSum.appendChild(sumLine);
    if (description && description !== summary) {
      const descLine = document.createElement("div");
      descLine.style.cssText = "color:var(--text-muted);font-size:var(--text-xs);"
        + "line-height:1.3;margin-top:2px;display:-webkit-box;"
        + "-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden";
      descLine.textContent = description;
      tdSum.appendChild(descLine);
    }
    // Full text in the title attribute for hover-to-read.
    if (description || summary) {
      tdSum.title = description && description !== summary ? description : summary;
    }
    if (item.matched_keywords && item.matched_keywords.length > 0) {
      const tagRow = document.createElement("div");
      tagRow.style.cssText = "margin-top:3px;display:flex;flex-wrap:wrap;gap:3px";
      item.matched_keywords.forEach(kw => {
        const tag = document.createElement("span");
        tag.style.cssText = "font-size:0.62rem;background:var(--accent);color:var(--accent-fg);padding:1px 6px;border-radius:3px;white-space:nowrap";
        tag.textContent = kw;
        tagRow.appendChild(tag);
      });
      tdSum.appendChild(tagRow);
    }
    tr.appendChild(tdSum);

    // Affected packages
    const tdAff = document.createElement("td");
    tdAff.style.cssText = "overflow:hidden;max-width:0";
    tdAff.appendChild(_affectedTags(item.affected));
    tr.appendChild(tdAff);

    // Published
    const tdPub = document.createElement("td");
    tdPub.className = "text-xs text-muted";
    tdPub.textContent = _relTime(item.published_at);
    if (item.published_at) {
      tdPub.title = _fmtDate(item.published_at);
    }
    tr.appendChild(tdPub);

    tbody.appendChild(tr);
  });
}

function _renderPagination(page, pages) {
  // Adapt to the shared helper's { page, total, page_size } shape.
  window.renderPagination("gh-pagination", { page, total: pages, page_size: 1 }, {
    tag: "button",
    prevNext: false,
    onPage: (p) => { _state.page = p; load(); },
  });
}

let _statsSeq = 0;
async function fetchStats() {
  const seq = ++_statsSeq;
  const statIds = ["gh-stat-total", "gh-stat-critical", "gh-stat-high", "gh-stat-medium", "gh-stat-low"];
  const statEls = statIds.map(id => document.getElementById(id));
  statEls.forEach(el => { if (el) el.style.opacity = "0.4"; });

  const params = new URLSearchParams();
  if (_state.severity) params.set("severity", _state.severity);
  if (_state.ecosystem) params.set("ecosystem", _state.ecosystem);
  if (_state.q) params.set("q", _state.q);
  if (_state.since) params.set("since", _state.since);
  if (_state.watchlistFilter) params.set("watchlist", "true");

  try {
    const resp = await window.api("/api/github/stats?" + params.toString());
    statEls.forEach(el => { if (el) el.style.opacity = ""; });
    if (seq !== _statsSeq || !resp.ok) return;
    const d = await resp.json();
    document.getElementById("gh-stat-total").textContent    = d.total.toLocaleString();
    document.getElementById("gh-stat-critical").textContent = d.critical.toLocaleString();
    document.getElementById("gh-stat-high").textContent     = d.high.toLocaleString();
    document.getElementById("gh-stat-medium").textContent   = d.medium.toLocaleString();
    document.getElementById("gh-stat-low").textContent      = d.low.toLocaleString();
  } catch {
    statEls.forEach(el => { if (el) el.style.opacity = ""; });
  }
}

async function load() {
  const seq = ++_feedSeq;
  const tbody = document.getElementById("gh-tbody");
  tbody.replaceChildren();
  const loadTr = document.createElement("tr");
  const loadTd = document.createElement("td");
  loadTd.colSpan = 6;
  loadTd.className = "text-center text-muted py-4";
  loadTd.textContent = "Loading…";
  loadTr.appendChild(loadTd);
  tbody.appendChild(loadTr);

  const params = new URLSearchParams({
    page: _state.page,
    page_size: _state.pageSize,
  });
  if (_state.severity) params.set("severity", _state.severity);
  if (_state.ecosystem) params.set("ecosystem", _state.ecosystem);
  if (_state.q) params.set("q", _state.q);
  if (_state.since) params.set("since", _state.since);
  if (_state.watchlistFilter) params.set("watchlist", "true");

  try {
    const resp = await window.api("/api/github?" + params.toString());
    if (seq !== _feedSeq) return;
    if (!resp.ok) throw new Error("HTTP " + resp.status);
    const data = await resp.json();
    if (seq !== _feedSeq) return;

    _renderTable(data.items || []);
    _renderPagination(data.page, data.pages);

    const summary = document.getElementById("gh-summary");
    const total = data.total || 0;
    if (total === 0) {
      summary.textContent = "0 advisories";
    } else {
      const start = (data.page - 1) * _state.pageSize + 1;
      const end = start + (data.items || []).length - 1;
      const word = total === 1 ? "advisory" : "advisories";
      summary.textContent = start + "–" + end + " of " + total.toLocaleString() + " " + word + " · page " + data.page;
    }
  } catch (e) {
    if (seq !== _feedSeq) return;
    const tbody2 = document.getElementById("gh-tbody");
    tbody2.replaceChildren();
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 6;
    td.className = "text-center text-danger py-4";
    td.textContent = "Failed to load advisories.";
    tr.appendChild(td);
    tbody2.appendChild(tr);
  }
}

// ── Watchlist ──────────────────────────────────────────────────────────────

const _wlCacheGet = window.watchlistCacheGet;
const _wlCacheSet = window.watchlistCacheSet;

function _renderWatchlistPills(keywords) {
  const container = document.getElementById("wl-tags");
  container.replaceChildren();
  const hint = document.getElementById("wl-hint");

  if (!keywords || keywords.length === 0) {
    hint.textContent = "Add keywords — matched against advisory summary and affected package names. Shared with CVE Intel.";
    return;
  }

  hint.textContent = "Shared with CVE Intel. Click × to remove a keyword.";
  keywords.forEach(entry => {
    const pill = document.createElement("span");
    pill.className = "badge bg-primary wl-tag d-inline-flex align-items-center gap-1 py-1 px-2";
    pill.style.cssText = "font-size:0.8rem;margin:0 4px 4px 0;cursor:default";
    pill.dataset.id = entry.id || "";

    const kwText = document.createTextNode(entry.keyword);
    pill.appendChild(kwText);

    const removeBtn = document.createElement("button");
    removeBtn.type = "button";
    removeBtn.className = "wl-remove-btn ms-1";
    removeBtn.setAttribute("aria-label", "Remove");
    removeBtn.style.cssText = "background:none;border:none;font-size:0.8em;line-height:1;padding:0 2px;cursor:pointer";
    removeBtn.textContent = "✕";
    removeBtn.addEventListener("click", () => _wlRemove(entry.id));
    pill.appendChild(removeBtn);

    container.appendChild(pill);
  });
}

async function _wlLoad(forceNetwork) {
  const cached = _wlCacheGet();
  if (cached && Array.isArray(cached) && !forceNetwork) {
    _state.watchlistKeywords = cached;
    _renderWatchlistPills(cached);
    return;
  }
  try {
    const resp = await window.api("/api/watchlist");
    if (!resp.ok) return;
    const data = await resp.json();
    const kws = Array.isArray(data) ? data : (data.keywords || []);
    _wlCacheSet(kws);
    _state.watchlistKeywords = kws;
    _renderWatchlistPills(kws);
  } catch {}
}

async function _wlAdd(keyword) {
  if (!keyword.trim()) return;
  try {
    const resp = await window.api("/api/watchlist", {
      method: "POST",
      body: JSON.stringify({keyword: keyword.trim()}),
    });
    if (!resp.ok) return;
    await _wlLoad(true);
    if (_state.watchlistFilter) { _state.page = 1; load(); }
  } catch {}
}

async function _wlRemove(id) {
  try {
    const resp = await window.api("/api/watchlist/" + encodeURIComponent(id), {method: "DELETE"});
    if (!resp.ok) return;
    await _wlLoad(true);
    if (_state.watchlistFilter) { _state.page = 1; load(); }
  } catch {}
}

// ── Watchlist card collapse ────────────────────────────────────────────────

const WL_COLLAPSE_KEY = () => "u" + (window._uid || "0") + "_wl_collapsed_github";

function _applyWlCollapse(collapsed) {
  const body    = document.getElementById("wl-card-body");
  const chevron = document.getElementById("wl-chevron");
  if (!body || !chevron) return;
  body.style.display        = collapsed ? "none" : "";
  chevron.style.transform   = collapsed ? "rotate(-90deg)" : "";
}

// ── Init ───────────────────────────────────────────────────────────────────

document.addEventListener("DOMContentLoaded", () => {
  const sinceInput    = document.getElementById("gh-since");
  const refreshBtn    = document.getElementById("gh-refresh-btn");
  const filterQ       = document.getElementById("filter-q");
  const filterSev     = document.getElementById("filter-severity");
  const filterEco     = document.getElementById("filter-ecosystem");
  const wlAddBtn      = document.getElementById("wl-add-btn");
  const wlInput       = document.getElementById("wl-input");
  const wlFilterBtn   = document.getElementById("wl-filter-btn");
  const wlCardHeader  = document.getElementById("wl-card-header");

  // Restore watchlist card collapse state
  const _wlCollapsed = localStorage.getItem(WL_COLLAPSE_KEY()) === "1";
  _applyWlCollapse(_wlCollapsed);

  wlCardHeader.addEventListener("click", (e) => {
    if (e.target.closest("#wl-filter-btn")) return;
    const next = localStorage.getItem(WL_COLLAPSE_KEY()) !== "1";
    localStorage.setItem(WL_COLLAPSE_KEY(), next ? "1" : "0");
    _applyWlCollapse(next);
  });

  // Default since: 30 days ago
  const d = new Date();
  d.setDate(d.getDate() - 30);
  sinceInput.value = d.toISOString().slice(0, 10);
  _state.since = sinceInput.value;

  sinceInput.addEventListener("change", () => {
    _state.since = sinceInput.value;
    _state.page = 1;
    load(); fetchStats();
  });

  refreshBtn.addEventListener("click", () => {
    _state.page = 1;
    load(); fetchStats();
  });

  let _qTimer;
  filterQ.addEventListener("input", () => {
    clearTimeout(_qTimer);
    _qTimer = setTimeout(() => {
      _state.q = filterQ.value.trim();
      _state.page = 1;
      load(); fetchStats();
    }, 350);
  });

  filterSev.addEventListener("change", () => {
    _state.severity = filterSev.value;
    _state.page = 1;
    load(); fetchStats();
  });

  filterEco.addEventListener("change", () => {
    _state.ecosystem = filterEco.value;
    _state.page = 1;
    load(); fetchStats();
  });

  wlAddBtn.addEventListener("click", () => {
    const kw = wlInput.value.trim();
    if (kw) { wlInput.value = ""; _wlAdd(kw); }
  });

  wlInput.addEventListener("keydown", e => {
    if (e.key === "Enter") {
      const kw = wlInput.value.trim();
      if (kw) { wlInput.value = ""; _wlAdd(kw); }
    }
  });

  wlFilterBtn.addEventListener("click", () => {
    _state.watchlistFilter = !_state.watchlistFilter;
    wlFilterBtn.classList.toggle("btn-secondary", _state.watchlistFilter);
    wlFilterBtn.classList.toggle("btn-outline-secondary", !_state.watchlistFilter);
    _state.page = 1;
    load(); fetchStats();
  });

  _wlLoad(false);
  load(); fetchStats();
});
