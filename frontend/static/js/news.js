let _state = { page: 1, page_size: 50 };
let _feedSeq = 0;
let _statsSeq = 0;

// _watchlist: [{id, keyword}] — id is server-assigned, null for optimistic entries
let _watchlist = [];
let _wlActive = false;
let _selectAllPages = false;
let _totalMatchingCount = 0;
// Set of cve_ids the user has ignored in this session (server-authoritative, cached here)
let _ignored = new Set();
window._ignored = _ignored;
// Timestamp of the last completed manual scan — CVEs cached after this are NEW
// localStorage keys (per-user fast cache — source of truth is the server)
const PREF_KEY     = () => "u" + window._uid + "_intel_prefs";

const escHtml = window.escapeHtml;

function _showSkeletonFeed(feed, n) {
  const frag = document.createDocumentFragment();
  const widths = ["110px","65px","45px"];
  for (let i = 0; i < n; i++) {
    const c = document.createElement("div");
    c.className = "card mb-3";
    c.innerHTML =
      '<div class="card-body">' +
        '<div class="d-flex gap-2 mb-2">' +
          widths.map(w => '<span class="skeleton sk-line" style="width:' + w + '"></span>').join("") +
        '</div>' +
        '<div class="skeleton sk-line mb-2" style="width:100%"></div>' +
        '<div class="skeleton sk-line" style="width:' + (62 + (i % 3) * 12) + '%"></div>' +
      '</div>';
    frag.appendChild(c);
  }
  feed.replaceChildren(frag);
}

// ── Watchlist — server-backed, localStorage as render cache ───────────────

function _saveWlCache() {
  window.watchlistCacheSet(_watchlist);
}

function _loadWlCache() {
  _watchlist = window.watchlistCacheGet() || [];
}

async function fetchWatchlist() {
  const res = await api("/api/watchlist");
  if (!res.ok) return;
  _watchlist = await res.json();
  _saveWlCache();
  renderWatchlistTags();
}

function renderWatchlistTags() {
  const container = document.getElementById("wl-tags");
  container.querySelectorAll(".wl-tag").forEach(el => el.remove());

  _watchlist.forEach((entry) => {
    const pill = document.createElement("span");
    pill.className = "badge bg-primary wl-tag d-inline-flex align-items-center gap-1 py-1 px-2";
    pill.style.fontSize = "0.8rem";
    pill.style.margin = "0 4px 4px 0";
    pill.dataset.id = entry.id || "";

    const count = entry.last_fetched_at ? (entry.fetched_count || 0) : null;
    const fetchedInfo = entry.last_fetched_at ? count + ' new last scan' : 'pending scan';

    pill.style.cursor = "pointer";
    pill.title = escHtml(entry.keyword) + ' · ' + fetchedInfo + '\nClick to filter';
    const countBadge = count !== null && count > 0
      ? '<span style="background:rgba(255,255,255,0.25);border-radius:8px;font-size:0.7em;padding:1px 5px;margin-left:2px">' + count + '</span>'
      : '';
    pill.innerHTML =
      escHtml(entry.keyword) +
      countBadge +
      '<button type="button" class="wl-remove-btn ms-1" style="background:none;border:none;color:rgba(255,255,255,0.6);font-size:0.8em;line-height:1;padding:0 2px;cursor:pointer" aria-label="Remove">✕</button>';

    pill.querySelector(".wl-remove-btn").addEventListener("click", (e) => {
      e.stopPropagation();
      removeKeyword(entry);
    });
    pill.addEventListener("click", () => {
      const q = document.getElementById("filter-q");
      if (q) {
        q.value = entry.keyword;
        // Turn off watchlist-wide filter so the per-keyword search takes over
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
    hint.textContent = _watchlist.length + " keyword(s) saved. Click \"Filter by watchlist\" to apply.";
  } else {
    hint.textContent = "Add keywords — matched against CVE ID and description anywhere.";
  }
}

async function addKeyword() {
  const input = document.getElementById("wl-input");
  const kw = input.value.trim();
  if (!kw) return;
  if (_watchlist.some(e => e.keyword === kw)) { input.value = ""; return; }

  // Optimistic render
  const optimistic = { id: null, keyword: kw };
  _watchlist.push(optimistic);
  _saveWlCache();
  input.value = "";
  renderWatchlistTags();
  if (_wlActive) reload();

  const res = await api("/api/watchlist", {
    method: "POST",
    body: JSON.stringify({ keyword: kw }),
  });
  if (res.ok) {
    const created = await res.json();
    // Replace optimistic entry with server entry (has real id)
    const idx = _watchlist.findIndex(e => e.keyword === kw && e.id === null);
    if (idx !== -1) _watchlist[idx] = created;
    _saveWlCache();
    renderWatchlistTags();
  } else {
    // Rollback
    _watchlist = _watchlist.filter(e => !(e.keyword === kw && e.id === null));
    _saveWlCache();
    renderWatchlistTags();
    toast("Failed to save keyword", "danger");
  }
}

async function removeKeyword(entry) {
  // Optimistic remove
  _watchlist = _watchlist.filter(e => e !== entry);
  _saveWlCache();
  renderWatchlistTags();
  if (_wlActive) reload();

  if (!entry.id) return;  // was never persisted
  const res = await api("/api/watchlist/" + entry.id, { method: "DELETE" });
  if (!res.ok && res.status !== 404) {
    // Rollback
    _watchlist.push(entry);
    _saveWlCache();
    renderWatchlistTags();
    toast("Failed to remove keyword", "danger");
  }
}

// ── Ignore list ────────────────────────────────────────────────────────────

async function fetchIgnored() {
  const res = await api("/api/watchlist/ignored");
  if (!res.ok) return;
  const ids = await res.json();
  _ignored = new Set(ids);
}

window.ignoreCve = async function ignoreCve(cveId) {
  _ignored.add(cveId);
  const card = document.querySelector('[data-cve-card="' + cveId + '"]');
  if (card) card.remove();
  _updateSelectedCount();
  const res = await api("/api/watchlist/ignore", {
    method: "POST",
    body: JSON.stringify({ cve_id: cveId }),
  });
  if (!res.ok) {
    _ignored.delete(cveId);
    toast("Failed to ignore CVE", "danger");
    reload();
    return;
  }
  loadStats();
  // Offer one-click undo for ~7 s — operators clicking the wrong row is the
  // single most common "wait I didn't mean to" panic on this feed.
  window.actionToast("Ignored " + cveId, {
    label: "Undo",
    onClick: async () => {
      const r = await api("/api/watchlist/ignore/" + encodeURIComponent(cveId),
                          { method: "DELETE" });
      if (r.ok) {
        _ignored.delete(cveId);
        toast("Restored " + cveId, "success", 2500);
        reload();
        loadStats();
      } else {
        toast("Undo failed", "danger");
      }
    },
  });
}

async function bulkIgnoreCves(cveIds) {
  if (!cveIds.length) return;
  cveIds.forEach(id => {
    _ignored.add(id);
    const card = document.querySelector('[data-cve-card="' + id + '"]');
    if (card) card.remove();
  });
  _updateSelectedCount();
  document.getElementById("select-all-cb").checked = false;
  const res = await api("/api/watchlist/ignore/bulk", {
    method: "POST",
    body: JSON.stringify({ cve_ids: cveIds }),
  });
  if (!res.ok) {
    toast("Bulk ignore failed", "danger");
    cveIds.forEach(id => _ignored.delete(id));
    reload();
  } else {
    loadStats();
  }
}

function _updateSelectedCount() {
  const checked = document.querySelectorAll(".cve-select-cb");
  const checkedCount = document.querySelectorAll(".cve-select-cb:checked").length;
  const allOnPageChecked = checked.length > 0 && checkedCount === checked.length;

  let banner = document.getElementById("select-all-pages-banner");

  if (_selectAllPages) {
    document.getElementById("selected-count").textContent = _totalMatchingCount.toLocaleString() + " selected (all matching)";
    document.getElementById("bulk-ignore-btn").disabled = false;
    if (banner) banner.classList.add("d-none");
  } else {
    document.getElementById("selected-count").textContent = checkedCount + " selected";
    document.getElementById("bulk-ignore-btn").disabled = checkedCount === 0;

    if (allOnPageChecked && _totalMatchingCount > checked.length) {
      if (!banner) {
        banner = document.createElement("div");
        banner.id = "select-all-pages-banner";
        banner.className = "alert alert-info py-1 px-3 mb-2 small d-flex align-items-center gap-2";
        banner.innerHTML =
          '<span>All <strong>' + checked.length + '</strong> items on this page are selected.</span>' +
          '<button class="btn btn-sm btn-link p-0" id="select-all-pages-btn">Select all <strong>' +
          _totalMatchingCount.toLocaleString() + '</strong> items matching your filters</button>';
        const toolbar = document.getElementById("ignore-toolbar");
        toolbar.parentNode.insertBefore(banner, toolbar.nextSibling);
        document.getElementById("select-all-pages-btn").addEventListener("click", () => {
          _selectAllPages = true;
          _updateSelectedCount();
        });
      } else {
        banner.classList.remove("d-none");
        banner.querySelector("span").innerHTML =
          'All <strong>' + checked.length + '</strong> items on this page are selected.';
        const btn = banner.querySelector("#select-all-pages-btn");
        if (btn) btn.innerHTML = 'Select all <strong>' + _totalMatchingCount.toLocaleString() + '</strong> items matching your filters';
      }
    } else if (banner) {
      banner.classList.add("d-none");
    }
  }
}

function _showIgnoreToolbar(show) {
  const tb = document.getElementById("ignore-toolbar");
  tb.classList.toggle("d-none", !show);
  if (!show) {
    _selectAllPages = false;
    document.getElementById("select-all-cb").checked = false;
    _updateSelectedCount();
  }
}

async function bulkIgnoreByFilter() {
  const p = _getNewsFilterParams();

  if (!confirm("Ignore all " + _totalMatchingCount.toLocaleString() + " matching CVEs?")) return;

  const res = await api("/api/watchlist/ignore/bulk-filter?" + p.toString(), { method: "POST" });
  if (res.ok) {
    const d = await res.json();
    const msg = d.truncated
      ? d.ignored + " CVEs ignored (capped at " + d.max_per_request + " per request — repeat to ignore more)"
      : d.ignored + " CVEs ignored";
    toast(msg, d.truncated ? "warning" : "success");
    _selectAllPages = false;
    reload();
    loadStats();
  } else {
    toast("Bulk ignore failed", "danger");
  }
}

// ── Preferences ────────────────────────────────────────────────────────────

function savePrefs() {
  localStorage.setItem(PREF_KEY(), JSON.stringify({
    all_time: document.getElementById("all-time-toggle").checked,
    wl_active: _wlActive,
    severity: document.getElementById("filter-severity").value,
    epss:            document.getElementById("filter-epss").value,
    kev:             document.getElementById("filter-kev").checked,
    changed:         document.getElementById("filter-changed").checked,
    new_only:        document.getElementById("filter-new").checked,
    exclude_unknown: document.getElementById("filter-exclude-unknown").checked,
  }));
}

function _defaultSinceDate() {
  const d = new Date();
  d.setDate(d.getDate() - (window._newsWindowDays || 90));
  return d.toISOString().slice(0, 10);
}

function restorePrefs() {
  try {
    const p = JSON.parse(localStorage.getItem(PREF_KEY()) || "{}");
    if (p.all_time !== undefined) document.getElementById("all-time-toggle").checked = p.all_time;
    document.getElementById("news-since").value = _defaultSinceDate();
    if (p.wl_active !== undefined) _wlActive = !!p.wl_active;
    if (p.severity) document.getElementById("filter-severity").value = p.severity;
    if (p.epss !== undefined) document.getElementById("filter-epss").value = p.epss || "";
    if (p.kev !== undefined) document.getElementById("filter-kev").checked = p.kev;
    if (p.changed !== undefined) document.getElementById("filter-changed").checked = p.changed;
    if (p.new_only !== undefined) document.getElementById("filter-new").checked = p.new_only;
    if (p.exclude_unknown !== undefined) document.getElementById("filter-exclude-unknown").checked = p.exclude_unknown;
  } catch (_) {}
  updateSinceInput();
}

function updateSinceInput() {
  const sinceInput = document.getElementById("news-since");
  const isAllTime = document.getElementById("all-time-toggle").checked;
  sinceInput.disabled = isAllTime;
  sinceInput.style.opacity = isAllTime ? "0.4" : "";
}

function _getNewsFilterParams() {
  const p = new URLSearchParams();
  const q           = document.getElementById("filter-q").value.trim();
  const severity    = document.getElementById("filter-severity").value;
  const kev         = document.getElementById("filter-kev").checked;
  const changed     = document.getElementById("filter-changed").checked;
  const newOnly     = document.getElementById("filter-new").checked;
  const allTime     = document.getElementById("all-time-toggle").checked;
  const since       = document.getElementById("news-since").value;
  const epss        = document.getElementById("filter-epss").value;
  const excUnknown  = document.getElementById("filter-exclude-unknown").checked;
  if (q)        p.set("q", q);
  if (severity) p.set("severity", severity);
  // Match the feed/stats param name. Export + bulk-ignore-by-filter used to
  // drift on "kev" vs "kev_only" — both endpoints now read kev_only, so this
  // single param feeds the feed, the export CSV, and "ignore all matching".
  if (kev)      p.set("kev_only", "true");
  if (changed)  p.set("changed_only", "true");
  if (newOnly)  p.set("new_only", "true");
  if (allTime)  p.set("all_time", "true");
  if (since && !allTime) p.set("since", since);
  if (epss)     p.set("epss_min", (parseFloat(epss) / 100).toFixed(4));
  if (!excUnknown) p.set("exclude_unknown", "false");
  if (_wlActive && _watchlist.length) p.set("watchlist", _watchlist.map(e => e.keyword).join(","));
  return p;
}

function getSince() {
  if (document.getElementById("all-time-toggle").checked) return null;
  return document.getElementById("news-since").value || null;
}

// ── API calls ──────────────────────────────────────────────────────────────

function isAllTime() {
  return document.getElementById("all-time-toggle").checked;
}

async function loadStats() {
  const p = new URLSearchParams();
  const since = getSince();
  if (isAllTime()) p.set("all_time", "true");
  else if (since) p.set("since", since);
  const q       = document.getElementById("filter-q").value.trim();
  const sev     = document.getElementById("filter-severity").value;
  const kev     = document.getElementById("filter-kev").checked;
  const changed = document.getElementById("filter-changed").checked;
  const newOnly = document.getElementById("filter-new").checked;
  const epss    = document.getElementById("filter-epss").value;
  if (q)       p.set("q", q);
  if (sev)     p.set("severity", sev);
  if (kev)     p.set("kev_only", "true");
  if (changed) p.set("changed_only", "true");
  if (newOnly) p.set("new_only", "true");
  if (epss && parseFloat(epss) > 0) p.set("epss_min", (parseFloat(epss) / 100).toFixed(4));
  if (_wlActive && _watchlist.length) p.set("watchlist", _watchlist.map(e => e.keyword).join(","));
  if (!document.getElementById("filter-exclude-unknown").checked) p.set("exclude_unknown", "false");

  const statEls = ["stat-total","stat-critical","stat-high","stat-medium","stat-low","stat-kev"]
    .map(id => document.getElementById(id));
  statEls.forEach(el => { if (el) el.style.opacity = "0.4"; });

  const seq = ++_statsSeq;
  const res = await api("/api/news/stats?" + p);
  statEls.forEach(el => { if (el) el.style.opacity = ""; });
  if (seq !== _statsSeq) return;
  if (!res.ok) return;
  const d = await res.json();
  document.getElementById("stat-total").textContent    = d.total.toLocaleString();
  document.getElementById("stat-critical").textContent = d.critical.toLocaleString();
  document.getElementById("stat-high").textContent     = d.high.toLocaleString();
  document.getElementById("stat-medium").textContent   = d.medium.toLocaleString();
  document.getElementById("stat-low").textContent      = d.low.toLocaleString();
  document.getElementById("stat-kev").textContent      = d.kev.toLocaleString();
}

async function loadFeed() {
  const q       = document.getElementById("filter-q").value.trim();
  const sev     = document.getElementById("filter-severity").value;
  const epss    = document.getElementById("filter-epss").value;
  const kev     = document.getElementById("filter-kev").checked;
  const changed = document.getElementById("filter-changed").checked;
  const newOnly = document.getElementById("filter-new").checked;
  const since   = getSince();

  const p = new URLSearchParams({ page: _state.page, page_size: _state.page_size });
  if (isAllTime()) p.set("all_time", "true");
  else if (since) p.set("since", since);
  if (q)       p.set("q", q);
  if (sev)     p.set("severity", sev);
  if (epss && parseFloat(epss) > 0) p.set("epss_min", (parseFloat(epss) / 100).toFixed(4));
  if (kev)     p.set("kev_only", "true");
  if (changed) p.set("changed_only", "true");
  if (newOnly) p.set("new_only", "true");
  if (_wlActive && _watchlist.length) p.set("watchlist", _watchlist.map(e => e.keyword).join(","));
  if (!document.getElementById("filter-exclude-unknown").checked) p.set("exclude_unknown", "false");

  const feed = document.getElementById("news-feed");
  const summary = document.getElementById("news-summary");
  const seq = ++_feedSeq;
  _showSkeletonFeed(feed, 7);

  const res = await api("/api/news?" + p);
  if (seq !== _feedSeq) return;
  if (!res.ok) {
    feed.innerHTML = '<div class="text-center text-danger py-5">Failed to load.</div>';
    return;
  }
  const data = await res.json();

  _totalMatchingCount = data.total;
  const newsSummary = document.getElementById("news-summary");
  if (data.total === 0) {
    newsSummary.textContent = "0 CVEs";
  } else {
    const start = (data.page - 1) * _state.page_size + 1;
    const end = start + data.items.length - 1;
    newsSummary.textContent = start + "–" + end + " of " + data.total.toLocaleString() + " CVE(s) · page " + data.page;
  }

  if (!data.items.length) {
    window.renderEmptyState(feed, {
      icon: "search",
      title: "No CVEs match your filters",
      sub: "Try widening the date range, dropping the watchlist filter, or lowering the EPSS threshold.",
    });
    document.getElementById("news-pagination").replaceChildren();
    return;
  }

  const wlTerms = _watchlist.length
    ? _watchlist.map(e => e.keyword.toLowerCase())
    : [];

  _showIgnoreToolbar(_wlActive);

  const fragment = document.createDocumentFragment();

  data.items.forEach(item => {
    const sev      = item.severity || "UNKNOWN";
    const sevColor = { CRITICAL: "var(--sev-critical)", HIGH: "var(--sev-high)", MEDIUM: "var(--sev-medium)", LOW: "var(--sev-low)", UNKNOWN: "var(--sev-unknown)" }[sev] || "var(--text-muted)";
    const pubDate  = item.published_date ? new Date(item.published_date) : null;
    const relTime  = pubDate ? window.formatRelativeTime(item.published_date) : "—";
    const absDate  = pubDate ? pubDate.toLocaleDateString("en-IN", { day: "2-digit", month: "short", year: "numeric" }) : "—";
    const desc     = item.description
      ? escHtml(item.description.slice(0, 260)) + (item.description.length > 260 ? "…" : "")
      : "<em class='text-muted'>No description.</em>";
    const cwes = (item.cwe_ids && item.cwe_ids.length)
      ? item.cwe_ids.slice(0, 3).map(c => '<span class="badge bg-light text-dark me-1 small">' + escHtml(c) + "</span>").join("")
      : "";

    const wlHits = wlTerms.filter(k =>
      (item.cve_id || "").toLowerCase().includes(k) ||
      (item.description || "").toLowerCase().includes(k)
    );
    const isWlHit = wlHits.length > 0;
    const newWindowHours = window._newMatchWindowHours || 168;
    const _newWindowAgo = new Date(Date.now() - newWindowHours * 3600 * 1000);
    const _7dAgo  = new Date(Date.now() - 7 * 24 * 3600 * 1000);
    const isNew     = item.first_cached_at && new Date(item.first_cached_at) > _newWindowAgo;
    const isChanged = !isNew && item.any_field_changed_at && new Date(item.any_field_changed_at) > _7dAgo;

    const card = document.createElement("div");
    card.className = "card mb-3";
    card.dataset.cveCard = item.cve_id;
    card.style.position = "relative";
    card.style.overflow = "hidden";
    if (!isNew && !isChanged) card.style.borderLeft = "3px solid " + (isWlHit ? "var(--accent)" : sevColor);

    const cbHtml = _wlActive
      ? '<div class="form-check mb-0 flex-shrink-0 me-1"><input class="form-check-input cve-select-cb" type="checkbox" data-cve-id="' + escHtml(item.cve_id) + '" style="cursor:pointer"></div>'
      : "";
    const ignoreBtn = _wlActive
      ? '<button class="btn btn-sm btn-link text-muted p-0 ms-2 ignore-btn" style="font-size:0.75rem;line-height:1" data-cve-id="' + escHtml(item.cve_id) + '" title="Ignore this CVE">Ignore</button>'
      : "";

    const epssBadge = window.epssBadgeHtml(item.epss_score);

    const newStrip = window.newStripHtml(isNew ? "new" : isChanged ? "changed" : null);

    card.innerHTML =
      newStrip +
      '<div class="card-body py-2 px-3" style="' + (isNew || isChanged ? 'margin-left:18px;' : '') + '">' +
        '<div class="d-flex align-items-start gap-2 flex-wrap">' +
          cbHtml +
          '<a href="#" class="fw-bold text-decoration-none" data-cve="' + escHtml(item.cve_id) + '" style="color:' + sevColor + ';font-size:0.92rem">' + escHtml(item.cve_id) + '</a>' +
          '<span class="badge severity-' + sev + '">' + sev + (item.cvss_v3_score != null ? " " + item.cvss_v3_score : "") + '</span>' +
          epssBadge +
          (item.is_kev ? '<span class="badge kev-badge">KEV</span>' : '') +
          (cvssAccessLabel(item.cvss_v3_vector) ? '<span style="font-size:var(--text-xs);color:var(--text-muted);font-weight:500" title="Attack vector · privileges required">' + cvssAccessLabel(item.cvss_v3_vector) + '</span>' : '') +
          wlHits.map(k => '<span class="badge me-1" style="background:transparent;color:var(--accent);border:1px solid var(--accent)" title="Matches watchlist keyword">★ ' + escHtml(k) + '</span>').join("") +
          cwes +
          ignoreBtn +
          '<span class="ms-auto text-muted small" title="' + absDate + '">' + relTime + '</span>' +
        '</div>' +
        '<p class="mb-0 mt-1 small text-secondary" style="line-height:1.4">' + desc + '</p>' +
      '</div>';

    fragment.appendChild(card);
  });

  feed.replaceChildren(fragment);
  feed.classList.remove("fade-in");
  void feed.offsetWidth;
  feed.classList.add("fade-in");
  window.renderPagination("news-pagination", data, {
    scrollTop: true,
    onPage: (p) => { _state.page = p; loadFeed(); },
  });
}

function reload() {
  _selectAllPages = false;
  _state.page = 1;
  savePrefs();
  loadStats();
  loadFeed();
}

// ── Init ───────────────────────────────────────────────────────────────────

const _WL_COLLAPSE_KEY = () => "u" + (window._uid || "0") + "_wl_collapsed_intel";

function _applyWlCollapse(collapsed) {
  const body    = document.getElementById("wl-card-body");
  const chevron = document.getElementById("wl-chevron");
  if (!body || !chevron) return;
  body.style.display      = collapsed ? "none" : "";
  chevron.style.transform = collapsed ? "rotate(-90deg)" : "";
}

document.addEventListener("DOMContentLoaded", () => {
  // Restore watchlist card collapse state
  const _wlCollapsed = localStorage.getItem(_WL_COLLAPSE_KEY()) === "1";
  _applyWlCollapse(_wlCollapsed);

  document.getElementById("wl-card-header").addEventListener("click", (e) => {
    if (e.target.closest("#wl-filter-btn")) return;
    const next = localStorage.getItem(_WL_COLLAPSE_KEY()) !== "1";
    localStorage.setItem(_WL_COLLAPSE_KEY(), next ? "1" : "0");
    _applyWlCollapse(next);
  });

  // Render from cache immediately, then sync from server in background
  _loadWlCache();
  restorePrefs();
  renderWatchlistTags();
  reload();
  fetchWatchlist();  // updates cache + re-renders tags once server responds
  fetchIgnored();    // load ignored list so feed can filter them

  document.getElementById("wl-add-btn").addEventListener("click", addKeyword);
  document.getElementById("wl-input").addEventListener("keydown", e => {
    if (e.key === "Enter") { e.preventDefault(); addKeyword(); }
  });

  document.getElementById("wl-filter-btn").addEventListener("click", () => {
    if (!_watchlist.length) return;
    _wlActive = !_wlActive;
    renderWatchlistTags();
    reload();
  });

  document.getElementById("select-all-cb").addEventListener("change", function() {
    _selectAllPages = false;
    document.querySelectorAll(".cve-select-cb").forEach(cb => cb.checked = this.checked);
    _updateSelectedCount();
  });

  document.getElementById("bulk-ignore-btn").addEventListener("click", () => {
    if (_selectAllPages) {
      bulkIgnoreByFilter();
    } else {
      const ids = Array.from(document.querySelectorAll(".cve-select-cb:checked")).map(cb => cb.dataset.cveId);
      bulkIgnoreCves(ids);
    }
  });

  // Shift-click range selection across the dynamically rendered cards.
  // Anchor is the last cve-select-cb the user clicked without shift; cleared
  // on feed re-render so we don't span a range across stale checkboxes.
  let _shiftAnchor = null;
  document.getElementById("news-feed").addEventListener("click", e => {
    const cb = e.target.closest(".cve-select-cb");
    if (!cb) return;
    if (e.shiftKey && _shiftAnchor && _shiftAnchor !== cb && document.body.contains(_shiftAnchor)) {
      const all = Array.from(document.querySelectorAll(".cve-select-cb"));
      const i = all.indexOf(_shiftAnchor);
      const j = all.indexOf(cb);
      if (i >= 0 && j >= 0) {
        const [lo, hi] = i < j ? [i, j] : [j, i];
        const want = cb.checked;
        for (let k = lo; k <= hi; k++) all[k].checked = want;
      }
    }
    _shiftAnchor = cb;
    _selectAllPages = false;
    _updateSelectedCount();
  });
  // Delegated handlers for dynamically rendered feed cards
  document.getElementById("news-feed").addEventListener("change", e => {
    if (e.target.classList.contains("cve-select-cb")) _updateSelectedCount();
  });
  document.getElementById("news-feed").addEventListener("click", e => {
    const btn = e.target.closest(".ignore-btn");
    if (btn) { e.preventDefault(); e.stopPropagation(); ignoreCve(btn.dataset.cveId); }
  });

  document.getElementById("all-time-toggle").addEventListener("change", () => {
    updateSinceInput();
    reload();
  });
  document.getElementById("news-since").addEventListener("change", reload);
  document.getElementById("news-refresh-btn").addEventListener("click", reload);
  document.getElementById("export-btn").addEventListener("click", () => {
    const p = new URLSearchParams();
    const selected = _selectAllPages
      ? []
      : Array.from(document.querySelectorAll(".cve-select-cb:checked")).map(cb => cb.dataset.cveId);

    if (selected.length > 0) {
      p.set("ids", selected.join(","));
    } else {
      const fp = _getNewsFilterParams();
      fp.forEach((v, k) => p.set(k, v));
    }
    window.location.href = "/api/export/intel?" + p.toString();
  });

  document.getElementById("filter-severity").addEventListener("change", reload);
  document.getElementById("filter-epss").addEventListener("change", reload);
  document.getElementById("filter-kev").addEventListener("change", reload);
  document.getElementById("filter-changed").addEventListener("change", reload);
  document.getElementById("filter-new").addEventListener("change", reload);
  document.getElementById("filter-exclude-unknown").addEventListener("change", reload);
  let _qTimer;
  document.getElementById("filter-q").addEventListener("input", () => {
    clearTimeout(_qTimer);
    _qTimer = setTimeout(reload, 300);
  });

  window._onScanComplete = function () { reload(); };
});
