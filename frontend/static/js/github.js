"use strict";

let _state = { page: 1, pageSize: 50 };
let _feedSeq = 0;
let _statsSeq = 0;
let _watchlist = [];
let _wlActive = false;
let _lastItems = [];
let _selected = new Set();
let _selectAllPages = false;
let _totalMatchingCount = 0;

const PREF_KEY = () => "u" + (window._uid || "0") + "_github_prefs";
const WL_COLLAPSE_KEY = () => "u" + (window._uid || "0") + "_wl_collapsed_github";
const escHtml = window.escapeHtml || (s => String(s ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;"));

function _showSkeletonTable(tbody, rows = 10) {
  const frag = document.createDocumentFragment();
  for (let i = 0; i < rows; i++) {
    const tr = document.createElement("tr");
    tr.innerHTML =
      '<td><span class="skeleton sk-line" style="width:16px;height:16px;display:inline-block"></span></td>' +
      '<td><span class="skeleton sk-line" style="width:125px;height:14px;display:inline-block"></span></td>' +
      '<td><span class="skeleton sk-line" style="width:65px;height:14px;display:inline-block"></span></td>' +
      '<td data-col="access"><span class="skeleton sk-line" style="width:72px;height:14px;display:inline-block"></span></td>' +
      '<td data-col="cve"><span class="skeleton sk-line" style="width:95px;height:14px;display:inline-block"></span></td>' +
      '<td><div class="skeleton sk-line mb-1" style="width:88%"></div><div class="skeleton sk-line" style="width:' + (52 + (i % 4) * 10) + '%"></div></td>' +
      '<td data-col="packages"><span class="skeleton sk-line" style="width:140px;height:14px;display:inline-block"></span></td>' +
      '<td data-col="published"><span class="skeleton sk-line" style="width:60px;height:14px;display:inline-block"></span></td>';
    frag.appendChild(tr);
  }
  tbody.replaceChildren(frag);
}

function _syncSelectAllHeader() {
  const all = document.querySelectorAll(".gh-select-cb");
  const hdr = document.getElementById("select-all-cb");
  if (!hdr) return;
  if (!all.length) {
    hdr.checked = false;
    hdr.indeterminate = false;
    return;
  }
  const checkedCount = document.querySelectorAll(".gh-select-cb:checked").length;
  hdr.checked = checkedCount === all.length;
  hdr.indeterminate = checkedCount > 0 && checkedCount < all.length;
}

function _updateSelectedCount() {
  const checked = document.querySelectorAll(".gh-select-cb");
  const checkedOnPage = document.querySelectorAll(".gh-select-cb:checked").length;
  const allOnPageChecked = checked.length > 0 && checkedOnPage === checked.length;
  const totalSelected = _selected.size;
  const tb = document.getElementById("bulk-bar");
  const hasSelection = _selectAllPages || totalSelected > 0;
  if (tb) tb.classList.toggle("d-none", !hasSelection);

  let banner = document.getElementById("select-all-pages-banner");

  if (_selectAllPages) {
    document.getElementById("selected-count").textContent = _totalMatchingCount.toLocaleString() + " advisory(s) selected (all matching)";
    if (banner) banner.classList.add("d-none");
  } else {
    document.getElementById("selected-count").textContent = totalSelected.toLocaleString() + " selected";

    if (allOnPageChecked && _totalMatchingCount > checked.length) {
      if (!banner) {
        banner = document.createElement("div");
        banner.id = "select-all-pages-banner";
        banner.className = "alert alert-info py-1 px-3 mb-2 small d-flex align-items-center gap-2";
        banner.innerHTML =
          '<span>All <strong>' + checked.length + '</strong> advisories on this page are selected.</span>' +
          '<button type="button" class="btn btn-sm btn-link p-0" id="select-all-pages-btn">Select all <strong>' +
          _totalMatchingCount.toLocaleString() + '</strong> advisories matching your filters</button>';
        const toolbar = document.getElementById("bulk-bar");
        toolbar.parentNode.insertBefore(banner, toolbar.nextSibling);
        document.getElementById("select-all-pages-btn").addEventListener("click", () => {
          _selectAllPages = true;
          _updateSelectedCount();
        });
      } else {
        banner.classList.remove("d-none");
        banner.querySelector("span").innerHTML =
          'All <strong>' + checked.length + '</strong> advisories on this page are selected.';
        const btn = banner.querySelector("#select-all-pages-btn");
        if (btn) btn.innerHTML = 'Select all <strong>' + _totalMatchingCount.toLocaleString() + '</strong> advisories matching your filters';
      }
    } else if (banner) {
      banner.classList.add("d-none");
    }
  }
  _syncSelectAllHeader();
}

function clearSelection() {
  _selected.clear();
  _selectAllPages = false;
  document.querySelectorAll(".gh-select-cb").forEach(cb => { cb.checked = false; });
  const selectAllCb = document.getElementById("select-all-cb");
  if (selectAllCb) { selectAllCb.checked = false; selectAllCb.indeterminate = false; }
  _updateSelectedCount();
}

function _defaultSinceDate() {
  const d = new Date();
  d.setDate(d.getDate() - (window._ghWindowDays || 30));
  const iso = d.toISOString().slice(0, 10);
  return iso < "2026-05-07" ? "2026-05-07" : iso;
}

function _hasNonDefaultFilters() {
  const q = document.getElementById("filter-q").value.trim();
  const sev = document.getElementById("filter-severity").value;
  const eco = document.getElementById("filter-ecosystem").value;
  const changed = document.getElementById("filter-changed").checked;
  const newOnly = document.getElementById("filter-new").checked;
  const allTime = document.getElementById("all-time-toggle").checked;
  const excUnknown = document.getElementById("filter-exclude-unknown").checked;
  const since = document.getElementById("gh-since").value;
  return Boolean(
    q || sev || eco || changed || newOnly || allTime || _wlActive || excUnknown ||
    (since && since !== _defaultSinceDate())
  );
}

function updateClearBtn() {
  const btn = document.getElementById("clear-filters-btn");
  if (btn) btn.classList.toggle("d-none", !_hasNonDefaultFilters());
}

function updateSinceInput() {
  const sinceInput = document.getElementById("gh-since");
  const isAllTime = document.getElementById("all-time-toggle").checked;
  sinceInput.disabled = isAllTime;
  sinceInput.style.opacity = isAllTime ? "0.4" : "";
}

function savePrefs() {
  localStorage.setItem(PREF_KEY(), JSON.stringify({
    all_time: document.getElementById("all-time-toggle").checked,
    wl_active: _wlActive,
    severity: document.getElementById("filter-severity").value,
    ecosystem: document.getElementById("filter-ecosystem").value,
    changed: document.getElementById("filter-changed").checked,
    new_only: document.getElementById("filter-new").checked,
    exclude_unknown: document.getElementById("filter-exclude-unknown").checked,
  }));
  updateClearBtn();
}

function restorePrefs() {
  try {
    const p = JSON.parse(localStorage.getItem(PREF_KEY()) || "{}");
    if (p.all_time !== undefined) document.getElementById("all-time-toggle").checked = !!p.all_time;
    document.getElementById("gh-since").value = _defaultSinceDate();
    if (p.wl_active !== undefined) _wlActive = !!p.wl_active;
    if (p.severity) document.getElementById("filter-severity").value = p.severity;
    if (p.ecosystem) document.getElementById("filter-ecosystem").value = p.ecosystem;
    if (p.changed !== undefined) document.getElementById("filter-changed").checked = !!p.changed;
    if (p.new_only !== undefined) document.getElementById("filter-new").checked = !!p.new_only;
    if (p.exclude_unknown !== undefined) document.getElementById("filter-exclude-unknown").checked = !!p.exclude_unknown;
  } catch (_) {}
  updateSinceInput();
  updateClearBtn();
}

function clearFilters() {
  document.getElementById("filter-q").value = "";
  document.getElementById("filter-severity").value = "";
  document.getElementById("filter-ecosystem").value = "";
  document.getElementById("filter-changed").checked = false;
  document.getElementById("filter-new").checked = false;
  document.getElementById("all-time-toggle").checked = false;
  document.getElementById("filter-exclude-unknown").checked = false;
  document.getElementById("gh-since").value = _defaultSinceDate();
  if (_wlActive) {
    _wlActive = false;
    renderWatchlistTags();
  }
  updateSinceInput();
  localStorage.removeItem(PREF_KEY());
  updateClearBtn();
  reload();
}

function _getGhFilterParams() {
  const p = new URLSearchParams();
  const q = document.getElementById("filter-q").value.trim();
  const severity = document.getElementById("filter-severity").value;
  const ecosystem = document.getElementById("filter-ecosystem").value;
  const changed = document.getElementById("filter-changed").checked;
  const newOnly = document.getElementById("filter-new").checked;
  const allTime = document.getElementById("all-time-toggle").checked;
  const since = document.getElementById("gh-since").value;
  const excUnknown = document.getElementById("filter-exclude-unknown").checked;

  if (q) p.set("q", q);
  if (severity) p.set("severity", severity);
  if (ecosystem) p.set("ecosystem", ecosystem);
  if (changed) p.set("changed_only", "true");
  if (newOnly) p.set("new_only", "true");
  if (allTime) p.set("all_time", "true");
  else if (since) p.set("since", since);
  if (excUnknown) p.set("exclude_unknown", "true");
  if (_wlActive && _watchlist.length) p.set("watchlist", "true");
  return p;
}

// ── Watchlist — shared with CVE Intel (/news) ─────────────────────────────

function _saveWlCache() {
  window.watchlistCacheSet(_watchlist);
}

function _loadWlCache() {
  _watchlist = window.watchlistCacheGet() || [];
}

function renderWatchlistTags() {
  const container = document.getElementById("wl-tags");
  container.replaceChildren();

  _watchlist.forEach(entry => {
    const pill = document.createElement("span");
    pill.className = "badge bg-primary wl-tag d-inline-flex align-items-center gap-1 py-1 px-2";
    pill.dataset.id = entry.id || "";

    const count = entry.ghsa_count !== undefined
      ? (entry.ghsa_count || 0)
      : (entry.last_fetched_at ? (entry.fetched_count || 0) : null);
    const fetchedInfo = count !== null
      ? count + (count === 1 ? " matching advisory" : " matching advisories")
      : "pending scan";
    pill.title = escHtml(entry.keyword) + " · " + fetchedInfo + "\nClick to filter";

    const countBadge = count !== null && count > 0
      ? '<span class="wl-tag-count">' + count + "</span>"
      : "";
    pill.innerHTML =
      escHtml(entry.keyword) +
      countBadge +
      '<button type="button" class="wl-remove-btn ms-1" aria-label="Remove">✕</button>';

    pill.querySelector(".wl-remove-btn").addEventListener("click", (e) => {
      e.stopPropagation();
      removeKeyword(entry);
    });
    pill.addEventListener("click", () => {
      const q = document.getElementById("filter-q");
      if (q) {
        q.value = entry.keyword;
        if (_wlActive) {
          _wlActive = false;
          renderWatchlistTags();
        }
        reload();
        q.focus();
      }
    });
    container.appendChild(pill);
  });

  const filterBtn = document.getElementById("wl-filter-btn");
  const active = _wlActive && _watchlist.length > 0;
  filterBtn.className = active
    ? "btn btn-sm btn-primary py-0 px-2"
    : "btn btn-sm btn-outline-secondary py-0 px-2";
  filterBtn.textContent = active ? "Watchlist active ✓" : "Filter by watchlist";

  const hint = document.getElementById("wl-hint");
  if (_watchlist.length > 0 && _wlActive) {
    hint.textContent = "Feed and stats filtered to " + _watchlist.length + " watchlist keyword(s). Click the button to turn off.";
  } else if (_watchlist.length > 0) {
    hint.textContent = _watchlist.length + " keyword(s) saved. Click \"Filter by watchlist\" to apply, or click any keyword pill to search it.";
  } else {
    hint.textContent = "Add keywords — matched against advisory summary, CVE/GHSA ID, and affected package names. Shared with CVE Intel.";
  }
}

async function fetchWatchlist() {
  const prevLen = _watchlist.length;
  const res = await window.api("/api/watchlist");
  if (!res.ok) return;
  const data = await res.json();
  _watchlist = Array.isArray(data) ? data : (data.keywords || []);
  if (!_watchlist.length && _wlActive) _wlActive = false;
  _saveWlCache();
  renderWatchlistTags();
  if (_wlActive && prevLen === 0 && _watchlist.length > 0) {
    reload();
  } else if (_lastItems.length > 0) {
    _renderTable(_lastItems);
  }
}

async function addKeyword() {
  const input = document.getElementById("wl-input");
  const kw = input.value.trim();
  if (!kw) return;
  if (_watchlist.some(e => e.keyword === kw)) { input.value = ""; return; }

  const optimistic = { id: null, keyword: kw };
  _watchlist.push(optimistic);
  _saveWlCache();
  input.value = "";
  renderWatchlistTags();
  if (_wlActive) reload();
  else if (_lastItems.length > 0) _renderTable(_lastItems);

  const res = await window.api("/api/watchlist", {
    method: "POST",
    body: JSON.stringify({ keyword: kw }),
  });
  if (res.ok) {
    const created = await res.json();
    const idx = _watchlist.findIndex(e => e.keyword === kw && e.id === null);
    if (idx !== -1) _watchlist[idx] = created;
    _saveWlCache();
    renderWatchlistTags();
    if (_wlActive) reload();
  } else {
    _watchlist = _watchlist.filter(e => !(e.keyword === kw && e.id === null));
    _saveWlCache();
    renderWatchlistTags();
    await window.apiErrorToast(res, "Failed to save keyword");
  }
}

async function removeKeyword(entry) {
  _watchlist = _watchlist.filter(e => e !== entry);
  if (!_watchlist.length && _wlActive) _wlActive = false;
  const qInput = document.getElementById("filter-q");
  if (qInput && qInput.value.trim().toLowerCase() === (entry.keyword || "").toLowerCase()) {
    qInput.value = "";
  }
  _saveWlCache();
  renderWatchlistTags();

  if (!entry.id) {
    reload();
    return;
  }
  const res = await window.api("/api/watchlist/" + encodeURIComponent(entry.id), { method: "DELETE" });
  if (!res.ok && res.status !== 404) {
    _watchlist.push(entry);
    _saveWlCache();
    renderWatchlistTags();
    await window.apiErrorToast(res, "Failed to remove keyword");
    return;
  }
  reload();
}

// ── Rendering ──────────────────────────────────────────────────────────────

function _affectedTags(affected) {
  const wrap = document.createElement("div");
  wrap.style.cssText = "width:100%;overflow:hidden";
  const MAX_SHOW = 3;
  const items = affected || [];
  if (!items.length) {
    const empty = document.createElement("span");
    empty.className = "text-muted text-xs";
    empty.textContent = "—";
    wrap.appendChild(empty);
    return wrap;
  }

  function _makeEntry(pkg, hidden) {
    const entry = document.createElement("div");
    entry.style.cssText = "overflow:hidden;margin-bottom:2px" + (hidden ? ";display:none" : "");

    const line1 = document.createElement("div");
    line1.style.cssText = "display:flex;align-items:center;gap:4px;overflow:hidden";

    const eco = document.createElement("span");
    eco.className = "eco-row-pill";
    eco.textContent = pkg.ecosystem || "?";
    line1.appendChild(eco);

    const name = document.createElement("span");
    name.style.cssText = "font-size:var(--text-xs);font-weight:500;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0";
    name.textContent = pkg.package_name || "";
    name.title = pkg.package_name || "";
    line1.appendChild(name);
    entry.appendChild(line1);

    if (pkg.vulnerable_version_range) {
      const ver = document.createElement("div");
      ver.className = "font-monospace";
      ver.style.cssText = "font-size:var(--text-2xs);color:var(--text-muted);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;padding-left:2px";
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
    more.style.cssText = "font-size:var(--text-xs);display:block";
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
      sub: "Try widening the date range, dropping the watchlist filter, or adjusting severity / ecosystem.",
      cta: _hasNonDefaultFilters()
        ? { label: "Clear filters", variant: "outline-secondary", onClick: clearFilters }
        : undefined,
      colspan: 8,
    });
    return;
  }

  const wlTerms = _watchlist.length
    ? _watchlist.map(e => e.keyword.toLowerCase())
    : [];

  const _24hAgo = new Date(Date.now() - 24 * 3600 * 1000);
  const _7dAgo  = new Date(Date.now() - 7 * 24 * 3600 * 1000);
  const _toUtc = s => window.parseUtc(s);

  const frag = document.createDocumentFragment();

  items.forEach(item => {
    const tr = document.createElement("tr");

    // 0. Selection Checkbox
    const tdCb = document.createElement("td");
    const cb = document.createElement("input");
    cb.type = "checkbox";
    cb.className = "form-check-input gh-select-cb";
    cb.dataset.ghsaId = item.ghsa_id;
    cb.checked = _selectAllPages || _selected.has(item.ghsa_id);
    tdCb.appendChild(cb);
    tr.appendChild(tdCb);

    // 1. GHSA ID + NEW / UPDATED Badges
    const tdId = document.createElement("td");
    if (item.html_url && /^https?:\/\//i.test(item.html_url)) {
      const a = document.createElement("a");
      a.href = item.html_url;
      a.target = "_blank";
      a.rel = "noopener noreferrer";
      a.className = "font-monospace text-xs fw-semibold";
      a.textContent = item.ghsa_id;
      tdId.appendChild(a);
    } else {
      const span = document.createElement("span");
      span.className = "font-monospace text-xs fw-semibold";
      span.textContent = item.ghsa_id;
      tdId.appendChild(span);
    }
    const isNew = item.fetched_at && _toUtc(item.fetched_at) > _24hAgo;
    const isUpdated = !isNew && item.updated_at && _toUtc(item.updated_at) > _7dAgo;
    if (isNew) {
      const newBadge = document.createElement("span");
      newBadge.className = "badge badge-new ms-1";
      newBadge.textContent = "NEW";
      tdId.appendChild(newBadge);
    } else if (isUpdated) {
      const updBadge = document.createElement("span");
      updBadge.className = "badge badge-changed ms-1";
      updBadge.textContent = "UPDATED";
      tdId.appendChild(updBadge);
    }
    tr.appendChild(tdId);

    // 2. Severity (with CVSS score, matching CVE Intel)
    const tdSev = document.createElement("td");
    tdSev.appendChild(window.severityScoreBadgeNode(item.severity, item.cvss_score));
    tr.appendChild(tdSev);

    // 3. Access (Attacker × creds)
    const tdAccess = document.createElement("td");
    tdAccess.dataset.col = "access";
    const accNode = typeof window.cvssAccessBadgeNode === "function"
      ? window.cvssAccessBadgeNode(item.cvss_vector)
      : null;
    if (accNode) {
      tdAccess.appendChild(accNode);
    } else {
      tdAccess.className = "text-muted text-xs";
      tdAccess.textContent = "—";
    }
    tr.appendChild(tdAccess);

    // 4. CVE
    const tdCve = document.createElement("td");
    tdCve.dataset.col = "cve";
    if (item.cve_id) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn btn-link btn-sm p-0 font-monospace text-xs fw-semibold";
      btn.textContent = item.cve_id;
      btn.addEventListener("click", () => {
        if (typeof window.openCveDetail === "function") {
          window.openCveDetail(item.cve_id);
        }
      });
      tdCve.appendChild(btn);
    } else {
      tdCve.className = "text-muted text-xs";
      tdCve.textContent = "—";
    }
    tr.appendChild(tdCve);

    // 5. Summary + description preview + watchlist pills
    const tdSum = document.createElement("td");
    const summary = item.summary || "";
    const description = item.description || "";
    const openAdvisory = () => {
      if (item.cve_id && typeof window.openCveDetail === "function") {
        window.openCveDetail(item.cve_id);
      } else if (item.html_url && /^https?:\/\//i.test(item.html_url)) {
        window.open(item.html_url, "_blank", "noopener,noreferrer");
      }
    };

    const sumLine = document.createElement("div");
    sumLine.style.cssText = "font-weight:500;cursor:pointer";
    sumLine.textContent = (summary.length > 110 ? summary.slice(0, 110) + "…" : summary) || "No summary provided.";
    sumLine.addEventListener("click", openAdvisory);
    tdSum.appendChild(sumLine);

    if (description && description !== summary) {
      const descLine = document.createElement("div");
      descLine.style.cssText = "color:var(--text-muted);font-size:var(--text-xs);"
        + "line-height:1.3;margin-top:2px;display:-webkit-box;"
        + "-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden;cursor:pointer";
      descLine.textContent = description;
      descLine.addEventListener("click", openAdvisory);
      tdSum.appendChild(descLine);
    }
    if (description || summary) {
      tdSum.title = description && description !== summary ? description : summary;
    }

    const pkgText = (item.affected || []).map(a => a.package_name || "").join(" ").toLowerCase();
    const clientHits = wlTerms.filter(k =>
      (item.ghsa_id || "").toLowerCase().includes(k) ||
      (item.cve_id || "").toLowerCase().includes(k) ||
      summary.toLowerCase().includes(k) ||
      description.toLowerCase().includes(k) ||
      (item.html_url || "").toLowerCase().includes(k) ||
      (pkgText && pkgText.includes(k))
    );
    const activeWlSet = new Set(wlTerms);
    const serverHits = (Array.isArray(item.matched_keywords) ? item.matched_keywords : [])
      .filter(k => !_watchlist.length || activeWlSet.has(String(k).toLowerCase()));
    const seenKw = new Set();
    const wlHits = [];
    [...serverHits, ...clientHits].forEach(k => {
      const low = String(k).toLowerCase();
      if (!seenKw.has(low)) {
        seenKw.add(low);
        wlHits.push(k);
      }
    });

    if (wlHits.length > 0) {
      const tagRow = document.createElement("div");
      tagRow.className = "feed-tag-row";
      wlHits.forEach(kw => {
        const tag = document.createElement("span");
        tag.className = "wl-row-pill";
        tag.title = "Matches watchlist keyword: " + kw;
        tag.textContent = "★ " + kw;
        tagRow.appendChild(tag);
      });
      tdSum.appendChild(tagRow);
    }
    tr.appendChild(tdSum);

    // 6. Affected packages
    const tdAff = document.createElement("td");
    tdAff.dataset.col = "packages";
    tdAff.style.cssText = "overflow:hidden;max-width:0";
    tdAff.appendChild(_affectedTags(item.affected));
    tr.appendChild(tdAff);

    // 7. Published
    const tdPub = document.createElement("td");
    tdPub.dataset.col = "published";
    tdPub.className = "text-xs text-muted";
    tdPub.textContent = window.formatRelativeTime(item.published_at);
    if (item.published_at) {
      tdPub.title = window.formatIsoDate(item.published_at);
    }
    tr.appendChild(tdPub);

    frag.appendChild(tr);
  });

  tbody.appendChild(frag);
}

async function fetchStats() {
  const seq = ++_statsSeq;
  const statIds = ["gh-stat-total", "gh-stat-critical", "gh-stat-high", "gh-stat-medium", "gh-stat-low"];
  const statEls = statIds.map(id => document.getElementById(id));
  statEls.forEach(el => { if (el) el.style.opacity = "0.4"; });

  const params = _getGhFilterParams();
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
  const summary = document.getElementById("gh-summary");
  const filterCount = document.getElementById("gh-filter-count");
  _showSkeletonTable(tbody, 10);

  const params = _getGhFilterParams();
  params.set("page", String(_state.page));
  params.set("page_size", String(_state.pageSize));

  try {
    const resp = await window.api("/api/github?" + params.toString());
    if (seq !== _feedSeq) return;
    if (!resp.ok) throw new Error("HTTP " + resp.status);
    const data = await resp.json();
    if (seq !== _feedSeq) return;

    const total = data.total || 0;
    _totalMatchingCount = total;
    _lastItems = data.items || [];
    _renderTable(_lastItems);
    _updateSelectedCount();

    window.renderPagination("gh-pagination", {
      page: data.page || 1,
      total: total,
      page_size: data.page_size || _state.pageSize,
    }, {
      scrollTop: true,
      hideIfSingle: false,
      onPage: (p) => { _state.page = p; load(); },
    });

    if (total === 0) {
      if (summary) summary.textContent = "0 advisories";
      if (filterCount) filterCount.textContent = "0 advisories";
    } else {
      const start = (data.page - 1) * _state.pageSize + 1;
      const end = start + _lastItems.length - 1;
      const word = total === 1 ? "advisory" : "advisories";
      if (summary) summary.textContent = start + "–" + end + " of " + total.toLocaleString() + " " + word + " · page " + data.page;
      if (filterCount) filterCount.textContent = total.toLocaleString() + " " + word;
    }
  } catch (_) {
    if (seq !== _feedSeq) return;
    tbody.replaceChildren();
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 8;
    td.className = "text-center text-danger py-4";
    td.textContent = "Failed to load advisories.";
    tr.appendChild(td);
    tbody.appendChild(tr);
  }
}

function reload() {
  clearSelection();
  _state.page = 1;
  savePrefs();
  fetchStats();
  load();
}

function _applyWlCollapse(collapsed) {
  const body    = document.getElementById("wl-card-body");
  const chevron = document.getElementById("wl-chevron");
  if (!body || !chevron) return;
  body.style.display      = collapsed ? "none" : "";
  chevron.style.transform = collapsed ? "rotate(-90deg)" : "";
}

// ── Init ───────────────────────────────────────────────────────────────────

document.addEventListener("DOMContentLoaded", () => {
  const _wlCollapsed = localStorage.getItem(WL_COLLAPSE_KEY()) === "1";
  _applyWlCollapse(_wlCollapsed);

  document.getElementById("wl-card-header").addEventListener("click", (e) => {
    if (e.target.closest("#wl-filter-btn")) return;
    const next = localStorage.getItem(WL_COLLAPSE_KEY()) !== "1";
    localStorage.setItem(WL_COLLAPSE_KEY(), next ? "1" : "0");
    _applyWlCollapse(next);
  });

  // Column visibility toggle
  (function () {
    const STORE_KEY = "gh_col_vis";
    const table = document.getElementById("gh-table");
    const menu = document.getElementById("gh-col-menu");
    if (!table || !menu) return;
    function applyVisibility(col, visible) {
      table.classList.toggle("hide-col-" + col, !visible);
    }
    function saveVis() {
      const state = {};
      menu.querySelectorAll("input[data-col]").forEach(cb => { state[cb.dataset.col] = cb.checked; });
      localStorage.setItem(STORE_KEY, JSON.stringify(state));
    }
    try {
      const state = JSON.parse(localStorage.getItem(STORE_KEY) || "{}");
      menu.querySelectorAll("input[data-col]").forEach(cb => {
        if (cb.dataset.col in state) cb.checked = state[cb.dataset.col];
        applyVisibility(cb.dataset.col, cb.checked);
      });
    } catch (_) {}
    menu.querySelectorAll("input[data-col]").forEach(cb => {
      cb.addEventListener("change", () => { applyVisibility(cb.dataset.col, cb.checked); saveVis(); });
    });
  })();

  _loadWlCache();
  restorePrefs();
  renderWatchlistTags();
  reload();
  fetchWatchlist();

  document.getElementById("wl-add-btn").addEventListener("click", addKeyword);
  document.getElementById("wl-input").addEventListener("keydown", e => {
    if (e.key === "Enter") { e.preventDefault(); addKeyword(); }
  });

  document.getElementById("wl-filter-btn").addEventListener("click", () => {
    if (!_watchlist.length && !_wlActive) return;
    _wlActive = !_wlActive;
    renderWatchlistTags();
    reload();
  });

  const clearBtn = document.getElementById("clear-filters-btn");
  if (clearBtn) clearBtn.addEventListener("click", clearFilters);

  document.getElementById("all-time-toggle").addEventListener("change", () => {
    updateSinceInput();
    reload();
  });
  document.getElementById("gh-since").addEventListener("change", reload);
  document.getElementById("gh-refresh-btn").addEventListener("click", reload);
  document.getElementById("export-btn").addEventListener("click", async () => {
    if (_selected.size > 0 && !_selectAllPages) {
      const res = await window.api("/api/export/github/selected", {
        method: "POST",
        body: JSON.stringify({ ids: Array.from(_selected) }),
      });
      if (!res.ok) { window.toast("Export failed", "danger"); return; }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url; a.download = "github_advisories.csv";
      document.body.appendChild(a); a.click();
      setTimeout(() => { URL.revokeObjectURL(url); a.remove(); }, 100);
    } else {
      const fp = _getGhFilterParams();
      window.location.href = "/api/export/github?" + fp.toString();
    }
  });

  const selectAllCb = document.getElementById("select-all-cb");
  if (selectAllCb) {
    selectAllCb.addEventListener("change", function () {
      if (!this.checked) {
        _selected.clear();
        _selectAllPages = false;
        document.querySelectorAll(".gh-select-cb").forEach(cb => { cb.checked = false; });
        _updateSelectedCount();
        return;
      }
      document.querySelectorAll(".gh-select-cb").forEach(cb => {
        cb.checked = true;
        _selected.add(cb.dataset.ghsaId);
      });
      _updateSelectedCount();
    });
  }

  let _shiftAnchor = null;
  const tbody = document.getElementById("gh-tbody");
  tbody.addEventListener("click", e => {
    const cb = e.target.closest(".gh-select-cb");
    if (!cb) return;
    const applyCb = (el) => {
      if (el.checked) _selected.add(el.dataset.ghsaId);
      else _selected.delete(el.dataset.ghsaId);
    };
    if (e.shiftKey && _shiftAnchor && _shiftAnchor !== cb && document.body.contains(_shiftAnchor)) {
      const all = Array.from(document.querySelectorAll(".gh-select-cb"));
      const i = all.indexOf(_shiftAnchor);
      const j = all.indexOf(cb);
      if (i >= 0 && j >= 0) {
        const [lo, hi] = i < j ? [i, j] : [j, i];
        const want = cb.checked;
        for (let k = lo; k <= hi; k++) {
          all[k].checked = want;
          applyCb(all[k]);
        }
      }
    } else {
      applyCb(cb);
    }
    _shiftAnchor = cb;
    _selectAllPages = false;
    _updateSelectedCount();
  });

  tbody.addEventListener("change", e => {
    if (e.target.classList.contains("gh-select-cb")) _updateSelectedCount();
  });

  const bulkClearBtn = document.getElementById("bulk-clear-btn");
  if (bulkClearBtn) bulkClearBtn.addEventListener("click", clearSelection);

  const bulkExportBtn = document.getElementById("bulk-export-btn");
  if (bulkExportBtn) {
    bulkExportBtn.addEventListener("click", () => {
      document.getElementById("export-btn").click();
    });
  }

  document.getElementById("filter-severity").addEventListener("change", reload);
  document.getElementById("filter-ecosystem").addEventListener("change", reload);
  document.getElementById("filter-changed").addEventListener("change", reload);
  document.getElementById("filter-new").addEventListener("change", reload);
  document.getElementById("filter-exclude-unknown").addEventListener("change", reload);

  let _qTimer;
  document.getElementById("filter-q").addEventListener("input", () => {
    clearTimeout(_qTimer);
    _qTimer = setTimeout(reload, 300);
  });

  window._onScanComplete = function () {
    fetchWatchlist();
    reload();
  };
});
