"use strict";

const KERNEL_CATALOG = [
  { key: "linux",   label: "Linux",   desc: "Linux Kernel" },
  { key: "windows", label: "Windows", desc: "Windows NT / Win32K / CLFS / AFD" },
  { key: "darwin",  label: "Darwin",  desc: "Darwin / XNU / IOKit / macOS" },
];

let _state = { page: 1, page_size: 50 };
let _feedSeq = 0;
let _statsSeq = 0;

// Selected kernels tracked by the user (defaults to all three: linux, windows, darwin)
let _selectedKernels = ["linux", "windows", "darwin"];
// Optional single-kernel focus when the user clicks a specific pill (null = all selected)
let _focusedKernel = null;
let _kernelCounts = { linux: null, windows: null, darwin: null };

let _lastItems = [];
let _selected = new Set();
let _selectAllPages = false;
let _totalMatchingCount = 0;
let _ignored = new Set();
window._ignored = _ignored;
window._wlActive = true;

const PREF_KEY = () => "u" + (window._uid || "0") + "_kernels_prefs";
const SELECTION_KEY = () => "u" + (window._uid || "0") + "_kernels_selection";
const _COLLAPSE_KEY = () => "u" + (window._uid || "0") + "_wl_collapsed_kernels";
const escHtml = window.escapeHtml || (s => String(s ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;"));

function _showSkeletonTable(tbody, rows = 10) {
  const frag = document.createDocumentFragment();
  for (let i = 0; i < rows; i++) {
    const tr = document.createElement("tr");
    tr.innerHTML =
      '<td class="ignore-col"><span class="skeleton sk-line" style="width:16px;height:16px;display:inline-block"></span></td>' +
      '<td><span class="skeleton sk-line" style="width:110px;height:14px;display:inline-block"></span></td>' +
      '<td data-col="kernel"><span class="skeleton sk-line" style="width:58px;height:14px;display:inline-block"></span></td>' +
      '<td><span class="skeleton sk-line" style="width:65px;height:14px;display:inline-block"></span></td>' +
      '<td data-col="access"><span class="skeleton sk-line" style="width:72px;height:14px;display:inline-block"></span></td>' +
      '<td data-col="kev_epss"><span class="skeleton sk-line" style="width:55px;height:14px;display:inline-block"></span></td>' +
      '<td><div class="skeleton sk-line mb-1" style="width:90%"></div><div class="skeleton sk-line" style="width:' + (55 + (i % 4) * 10) + '%"></div></td>' +
      '<td data-col="published"><span class="skeleton sk-line" style="width:60px;height:14px;display:inline-block"></span></td>' +
      '<td class="ignore-col"><span class="skeleton sk-line" style="width:40px;height:14px;display:inline-block"></span></td>';
    frag.appendChild(tr);
  }
  tbody.replaceChildren(frag);
}

// ── Kernel Selection state & pills ─────────────────────────────────────────

function _loadSelection() {
  try {
    const raw = JSON.parse(localStorage.getItem(SELECTION_KEY()) || "null");
    if (Array.isArray(raw)) {
      const valid = raw.filter(k => KERNEL_CATALOG.some(c => c.key === k));
      _selectedKernels = valid;
    }
  } catch (_) {}
}

function _saveSelection() {
  try {
    localStorage.setItem(SELECTION_KEY(), JSON.stringify(_selectedKernels));
  } catch (_) {}
}

function _effectiveKernelKeys() {
  if (_focusedKernel && _selectedKernels.includes(_focusedKernel)) {
    return [_focusedKernel];
  }
  return _selectedKernels.slice();
}

function renderKernelPills() {
  const container = document.getElementById("kernel-tags");
  const selectEl = document.getElementById("kernel-select");
  const addBtn = document.getElementById("kernel-add-btn");
  const quickAdd = document.getElementById("kernel-quick-add");
  const filterBtn = document.getElementById("kernel-filter-btn");
  const hint = document.getElementById("kernel-hint");

  if (!container) return;
  container.replaceChildren();

  _selectedKernels.forEach(key => {
    const meta = KERNEL_CATALOG.find(c => c.key === key);
    if (!meta) return;
    const isFocused = _focusedKernel === key;
    const pill = document.createElement("span");
    pill.className = "badge wl-tag d-inline-flex align-items-center gap-1 py-1 px-2 " +
      (isFocused ? "bg-primary kernel-pill-focused" : "bg-primary");
    if (_focusedKernel && !isFocused) {
      pill.style.opacity = "0.55";
    }
    pill.dataset.kernel = key;

    const count = _kernelCounts[key];
    const countBadge = count !== null && count !== undefined
      ? '<span class="wl-tag-count">' + count.toLocaleString() + '</span>'
      : '';

    pill.title = meta.label + " (" + meta.desc + ")" +
      (count != null ? " · " + count.toLocaleString() + " CVEs" : "") +
      "\nClick to filter";

    pill.innerHTML =
      escHtml(meta.label) +
      countBadge +
      '<button type="button" class="wl-remove-btn ms-1" aria-label="Remove ' + escHtml(meta.label) + '">✕</button>';

    pill.querySelector(".wl-remove-btn").addEventListener("click", (e) => {
      e.stopPropagation();
      removeKernel(key);
    });

    pill.addEventListener("click", () => {
      if (_focusedKernel === key) {
        _focusedKernel = null;
      } else {
        _focusedKernel = key;
      }
      renderKernelPills();
      reload();
    });

    container.appendChild(pill);
  });

  // Update dropdown & quick-add buttons for unselected kernels
  const remaining = KERNEL_CATALOG.filter(c => !_selectedKernels.includes(c.key));
  if (selectEl && addBtn) {
    selectEl.replaceChildren();
    if (remaining.length === 0) {
      const opt = document.createElement("option");
      opt.value = "";
      opt.textContent = "All kernels added";
      selectEl.appendChild(opt);
      selectEl.disabled = true;
      addBtn.disabled = true;
    } else {
      remaining.forEach(c => {
        const opt = document.createElement("option");
        opt.value = c.key;
        opt.textContent = c.label + " — " + c.desc;
        selectEl.appendChild(opt);
      });
      selectEl.disabled = false;
      addBtn.disabled = false;
    }
  }

  if (quickAdd) {
    quickAdd.replaceChildren();
    remaining.forEach(c => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn btn-sm btn-outline-secondary py-0 px-2 text-xs";
      btn.textContent = "+ " + c.label;
      btn.addEventListener("click", () => addKernel(c.key));
      quickAdd.appendChild(btn);
    });
  }

  if (filterBtn) {
    if (_focusedKernel) {
      const meta = KERNEL_CATALOG.find(c => c.key === _focusedKernel);
      filterBtn.className = "btn btn-sm btn-outline-primary py-0 px-2";
      filterBtn.textContent = "Showing: " + (meta ? meta.label : _focusedKernel) + " (Show all)";
    } else if (_selectedKernels.length < KERNEL_CATALOG.length) {
      filterBtn.className = "btn btn-sm btn-outline-secondary py-0 px-2";
      filterBtn.textContent = "Add all 3 kernels";
    } else {
      filterBtn.className = "btn btn-sm btn-primary py-0 px-2";
      filterBtn.textContent = "All selected ✓";
    }
  }

  if (hint) {
    if (_selectedKernels.length === 0) {
      hint.textContent = "No kernels selected. Select Linux, Windows, or Darwin above to view kernel CVEs.";
    } else if (_focusedKernel) {
      const meta = KERNEL_CATALOG.find(c => c.key === _focusedKernel);
      hint.textContent = "Filtered to " + (meta ? meta.label : _focusedKernel) + " kernel CVEs. Click the pill again or \"Showing: ...\" to view all selected kernels.";
    } else {
      const names = _selectedKernels.map(k => (KERNEL_CATALOG.find(c => c.key === k) || {}).label || k).join(", ");
      hint.textContent = "Tracking " + names + ". Click any kernel pill to isolate it, or use ✕ to remove from selection.";
    }
  }
}

function addKernel(key) {
  const k = key || (document.getElementById("kernel-select") || {}).value;
  if (!k || _selectedKernels.includes(k)) return;
  _selectedKernels.push(k);
  // Keep canonical order: linux, windows, darwin
  const order = KERNEL_CATALOG.map(c => c.key);
  _selectedKernels.sort((a, b) => order.indexOf(a) - order.indexOf(b));
  _saveSelection();
  renderKernelPills();
  reload();
}

function removeKernel(key) {
  _selectedKernels = _selectedKernels.filter(k => k !== key);
  if (_focusedKernel === key) _focusedKernel = null;
  _saveSelection();
  renderKernelPills();
  reload();
}

// ── Ignore list (shared with CVE Intel) ────────────────────────────────────

async function fetchIgnored() {
  const res = await api("/api/watchlist/ignored");
  if (!res.ok) return;
  const ids = await res.json();
  _ignored = new Set(ids);
  window._ignored = _ignored;
}

window.ignoreCve = async function ignoreCve(cveId) {
  _ignored.add(cveId);
  _selected.delete(cveId);
  const row = document.querySelector('tr[data-cve-row="' + cveId + '"]');
  if (row) row.remove();
  _updateSelectedCount();
  const res = await api("/api/watchlist/ignore", {
    method: "POST",
    body: JSON.stringify({ cve_id: cveId }),
  });
  if (!res.ok) {
    _ignored.delete(cveId);
    await window.apiErrorToast(res, "Failed to ignore CVE");
    reload();
    return;
  }
  loadStats();
  loadFeed();
  window.actionToast("Ignored " + cveId, {
    label: "Undo",
    onClick: async () => {
      const r = await api("/api/watchlist/ignore/" + encodeURIComponent(cveId), { method: "DELETE" });
      if (r.ok) {
        _ignored.delete(cveId);
        toast("Restored " + cveId, "success", 2500);
        reload();
      } else {
        await window.apiErrorToast(r, "Undo failed");
      }
    },
  });
};

async function bulkIgnoreCves(cveIds) {
  if (!cveIds.length) return;
  cveIds.forEach(id => {
    _ignored.add(id);
    _selected.delete(id);
    const row = document.querySelector('tr[data-cve-row="' + id + '"]');
    if (row) row.remove();
  });
  _updateSelectedCount();
  document.getElementById("select-all-cb").checked = false;
  const res = await api("/api/watchlist/ignore/bulk", {
    method: "POST",
    body: JSON.stringify({ cve_ids: cveIds }),
  });
  if (!res.ok) {
    await window.apiErrorToast(res, "Bulk ignore failed");
    cveIds.forEach(id => _ignored.delete(id));
    reload();
  } else {
    loadStats();
    loadFeed();
  }
}

function _syncSelectAllHeader() {
  const all = document.querySelectorAll(".cve-select-cb");
  const hdr = document.getElementById("select-all-cb");
  if (!hdr) return;
  if (!all.length) {
    hdr.checked = false;
    hdr.indeterminate = false;
    return;
  }
  const checkedCount = document.querySelectorAll(".cve-select-cb:checked").length;
  hdr.checked = checkedCount === all.length;
  hdr.indeterminate = checkedCount > 0 && checkedCount < all.length;
}

function _updateSelectedCount() {
  const checked = document.querySelectorAll(".cve-select-cb");
  const checkedOnPage = document.querySelectorAll(".cve-select-cb:checked").length;
  const allOnPageChecked = checked.length > 0 && checkedOnPage === checked.length;
  const totalSelected = _selected.size;
  const tb = document.getElementById("ignore-toolbar");
  const hasSelection = _selectAllPages || totalSelected > 0;
  if (tb) tb.classList.toggle("d-none", !hasSelection);

  let banner = document.getElementById("select-all-pages-banner");

  if (_selectAllPages) {
    document.getElementById("selected-count").textContent = _totalMatchingCount.toLocaleString() + " CVE(s) selected (all matching)";
    document.getElementById("bulk-ignore-btn").disabled = false;
    if (banner) banner.classList.add("d-none");
  } else {
    document.getElementById("selected-count").textContent = totalSelected.toLocaleString() + " selected";
    document.getElementById("bulk-ignore-btn").disabled = totalSelected === 0;

    if (allOnPageChecked && _totalMatchingCount > checked.length) {
      if (!banner) {
        banner = document.createElement("div");
        banner.id = "select-all-pages-banner";
        banner.className = "alert alert-info py-1 px-3 mb-2 small d-flex align-items-center gap-2";
        banner.innerHTML =
          '<span>All <strong>' + checked.length + '</strong> items on this page are selected.</span>' +
          '<button type="button" class="btn btn-sm btn-link p-0" id="select-all-pages-btn">Select all <strong>' +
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
  _syncSelectAllHeader();
}

function clearSelection() {
  _selected.clear();
  _selectAllPages = false;
  document.querySelectorAll(".cve-select-cb").forEach(cb => { cb.checked = false; });
  const selectAllCb = document.getElementById("select-all-cb");
  if (selectAllCb) { selectAllCb.checked = false; selectAllCb.indeterminate = false; }
  _updateSelectedCount();
}

async function bulkIgnoreByFilter() {
  const p = _getFilterParams();
  if (!confirm("Ignore all " + _totalMatchingCount.toLocaleString() + " matching kernel CVEs?")) return;
  const res = await api("/api/kernels/ignore/bulk-filter?" + p.toString(), { method: "POST" });
  if (res.ok) {
    const d = await res.json();
    const msg = d.truncated
      ? d.ignored + " CVEs ignored (capped at " + d.max_per_request + " per request — repeat to ignore more)"
      : d.ignored + " CVEs ignored";
    toast(msg, d.truncated ? "warning" : "success");
    _selectAllPages = false;
    reload();
  } else {
    await window.apiErrorToast(res, "Bulk ignore failed");
  }
}

// ── Filters & Preferences ──────────────────────────────────────────────────

function _defaultSinceDate() {
  const d = new Date();
  d.setDate(d.getDate() - (window._newsWindowDays || 90));
  const iso = d.toISOString().slice(0, 10);
  return iso < "2026-05-07" ? "2026-05-07" : iso;
}

function _hasNonDefaultFilters() {
  const q = document.getElementById("filter-q").value.trim();
  const sev = document.getElementById("filter-severity").value;
  const epss = document.getElementById("filter-epss").value;
  const kev = document.getElementById("filter-kev").checked;
  const changed = document.getElementById("filter-changed").checked;
  const newOnly = document.getElementById("filter-new").checked;
  const allTime = document.getElementById("all-time-toggle").checked;
  const excUnknown = document.getElementById("filter-exclude-unknown").checked;
  const since = document.getElementById("kernels-since").value;
  return Boolean(
    q || sev || epss || kev || changed || newOnly || allTime || excUnknown ||
    _focusedKernel !== null ||
    _selectedKernels.length !== KERNEL_CATALOG.length ||
    (since && since !== _defaultSinceDate())
  );
}

function updateClearBtn() {
  const btn = document.getElementById("clear-filters-btn");
  if (btn) btn.classList.toggle("d-none", !_hasNonDefaultFilters());
}

function clearFilters() {
  document.getElementById("filter-q").value = "";
  document.getElementById("filter-severity").value = "";
  document.getElementById("filter-epss").value = "";
  document.getElementById("filter-kev").checked = false;
  document.getElementById("filter-changed").checked = false;
  document.getElementById("filter-new").checked = false;
  document.getElementById("all-time-toggle").checked = false;
  document.getElementById("filter-exclude-unknown").checked = false;
  document.getElementById("kernels-since").value = _defaultSinceDate();
  _focusedKernel = null;
  _selectedKernels = KERNEL_CATALOG.map(c => c.key);
  _saveSelection();
  renderKernelPills();
  updateSinceInput();
  localStorage.removeItem(PREF_KEY());
  updateClearBtn();
  reload();
}

function savePrefs() {
  localStorage.setItem(PREF_KEY(), JSON.stringify({
    all_time: document.getElementById("all-time-toggle").checked,
    focused_kernel: _focusedKernel,
    severity: document.getElementById("filter-severity").value,
    epss: document.getElementById("filter-epss").value,
    kev: document.getElementById("filter-kev").checked,
    changed: document.getElementById("filter-changed").checked,
    new_only: document.getElementById("filter-new").checked,
    exclude_unknown: document.getElementById("filter-exclude-unknown").checked,
  }));
  updateClearBtn();
}

function restorePrefs() {
  try {
    const p = JSON.parse(localStorage.getItem(PREF_KEY()) || "{}");
    if (p.all_time !== undefined) document.getElementById("all-time-toggle").checked = p.all_time;
    document.getElementById("kernels-since").value = _defaultSinceDate();
    if (p.focused_kernel && _selectedKernels.includes(p.focused_kernel)) {
      _focusedKernel = p.focused_kernel;
    }
    if (p.severity) document.getElementById("filter-severity").value = p.severity;
    if (p.epss !== undefined) document.getElementById("filter-epss").value = p.epss || "";
    if (p.kev !== undefined) document.getElementById("filter-kev").checked = p.kev;
    if (p.changed !== undefined) document.getElementById("filter-changed").checked = p.changed;
    if (p.new_only !== undefined) document.getElementById("filter-new").checked = p.new_only;
    if (p.exclude_unknown !== undefined) document.getElementById("filter-exclude-unknown").checked = p.exclude_unknown;
  } catch (_) {}
  updateSinceInput();
  updateClearBtn();
}

function updateSinceInput() {
  const sinceInput = document.getElementById("kernels-since");
  const isAllTime = document.getElementById("all-time-toggle").checked;
  sinceInput.disabled = isAllTime;
  sinceInput.style.opacity = isAllTime ? "0.4" : "";
}

function _getFilterParams() {
  const p = new URLSearchParams();
  const q          = document.getElementById("filter-q").value.trim();
  const severity   = document.getElementById("filter-severity").value;
  const kev        = document.getElementById("filter-kev").checked;
  const changed    = document.getElementById("filter-changed").checked;
  const newOnly    = document.getElementById("filter-new").checked;
  const allTime    = document.getElementById("all-time-toggle").checked;
  const since      = document.getElementById("kernels-since").value;
  const epss       = document.getElementById("filter-epss").value;
  const excUnknown = document.getElementById("filter-exclude-unknown").checked;

  const keys = _effectiveKernelKeys();
  p.set("kernels", keys.join(","));
  if (q)          p.set("q", q);
  if (severity)   p.set("severity", severity);
  if (kev)        p.set("kev_only", "true");
  if (changed)    p.set("changed_only", "true");
  if (newOnly)    p.set("new_only", "true");
  if (allTime)    p.set("all_time", "true");
  if (since && !allTime) p.set("since", since);
  if (epss && parseFloat(epss) > 0) p.set("epss_min", (parseFloat(epss) / 100).toFixed(4));
  if (excUnknown) p.set("exclude_unknown", "true");
  return p;
}

// ── API calls & Rendering ──────────────────────────────────────────────────

async function loadStats() {
  const p = _getFilterParams();
  const statEls = ["stat-total", "stat-critical", "stat-high", "stat-medium", "stat-low", "stat-unscored", "stat-kev"]
    .map(id => document.getElementById(id));
  statEls.forEach(el => { if (el) el.style.opacity = "0.4"; });

  const seq = ++_statsSeq;
  const res = await api("/api/kernels/stats?" + p.toString());
  statEls.forEach(el => { if (el) el.style.opacity = ""; });
  if (seq !== _statsSeq) return;
  if (!res.ok) return;
  const d = await res.json();

  document.getElementById("stat-total").textContent    = d.total.toLocaleString();
  document.getElementById("stat-critical").textContent = d.critical.toLocaleString();
  document.getElementById("stat-high").textContent     = d.high.toLocaleString();
  document.getElementById("stat-medium").textContent   = d.medium.toLocaleString();
  document.getElementById("stat-low").textContent      = d.low.toLocaleString();
  const unscoredEl = document.getElementById("stat-unscored");
  if (unscoredEl) {
    unscoredEl.textContent = d.unscored.toLocaleString() + " unscored";
  }
  document.getElementById("stat-kev").textContent      = d.kev.toLocaleString();

  if (d.counts) {
    _kernelCounts = {
      linux: d.counts.linux ?? 0,
      windows: d.counts.windows ?? 0,
      darwin: d.counts.darwin ?? 0,
    };
    renderKernelPills();
  }
}

function _kernelBadgeNode(kernels) {
  const wrap = document.createElement("div");
  wrap.className = "d-flex flex-wrap gap-1";
  const list = Array.isArray(kernels) && kernels.length ? kernels : ["Kernel"];
  list.forEach(k => {
    const span = document.createElement("span");
    const slug = String(k).toLowerCase();
    span.className = "badge kernel-badge kernel-badge-" + slug;
    span.textContent = k;
    wrap.appendChild(span);
  });
  return wrap;
}

function _renderTable(items, tbody) {
  tbody.replaceChildren();

  if (!items || items.length === 0) {
    window.renderEmptyState(tbody, {
      icon: "search",
      title: _selectedKernels.length === 0
        ? "No kernels selected"
        : "No kernel CVEs match your filters",
      sub: _selectedKernels.length === 0
        ? "Add Linux, Windows, or Darwin in the Kernel Selection bar above."
        : "Try widening the date range, enabling All time, or clearing active filters.",
      cta: _hasNonDefaultFilters()
        ? { label: "Reset filters", variant: "outline-secondary", onClick: clearFilters }
        : undefined,
      colspan: 9,
    });
    return;
  }

  const _24hAgo = new Date(Date.now() - 24 * 3600 * 1000);
  const _7dAgo  = new Date(Date.now() - 7 * 24 * 3600 * 1000);
  const _toUtc = s => window.parseUtc(s);

  const frag = document.createDocumentFragment();

  items.forEach(item => {
    const tr = document.createElement("tr");
    tr.dataset.cveRow = item.cve_id;

    // 1. Selection Checkbox
    const tdCb = document.createElement("td");
    tdCb.className = "ignore-col";
    const cb = document.createElement("input");
    cb.type = "checkbox";
    cb.className = "form-check-input cve-select-cb";
    cb.dataset.cveId = item.cve_id;
    cb.checked = _selectAllPages || _selected.has(item.cve_id);
    tdCb.appendChild(cb);
    tr.appendChild(tdCb);

    // 2. CVE ID + NEW / CHANGED Badges
    const tdId = document.createElement("td");
    const btnId = document.createElement("button");
    btnId.type = "button";
    btnId.className = "btn btn-link btn-sm p-0 font-monospace text-xs fw-semibold";
    btnId.textContent = item.cve_id;
    btnId.addEventListener("click", () => {
      if (typeof window.openCveDetail === "function") {
        window.openCveDetail(item.cve_id);
      }
    });
    tdId.appendChild(btnId);

    const isNew = item.first_cached_at && _toUtc(item.first_cached_at) > _24hAgo;
    const isChanged = !isNew && item.any_field_changed_at && _toUtc(item.any_field_changed_at) > _7dAgo;

    if (isNew) {
      const newBadge = document.createElement("span");
      newBadge.className = "badge badge-new ms-1";
      newBadge.textContent = "NEW";
      tdId.appendChild(newBadge);
    } else if (isChanged) {
      const changedBadge = document.createElement("span");
      changedBadge.className = "badge badge-changed ms-1";
      changedBadge.textContent = "CHANGED";
      tdId.appendChild(changedBadge);
    }
    tr.appendChild(tdId);

    // 3. Kernel family badge
    const tdKernel = document.createElement("td");
    tdKernel.dataset.col = "kernel";
    tdKernel.appendChild(_kernelBadgeNode(item.kernels));
    tr.appendChild(tdKernel);

    // 4. Severity
    const tdSev = document.createElement("td");
    tdSev.appendChild(window.severityScoreBadgeNode(item.severity, item.cvss_v3_score));
    tr.appendChild(tdSev);

    // 5. Access (Attacker × creds)
    const tdAccess = document.createElement("td");
    tdAccess.dataset.col = "access";
    const accNode = typeof window.cvssAccessBadgeNode === "function"
      ? window.cvssAccessBadgeNode(item.cvss_v3_vector)
      : null;
    if (accNode) {
      tdAccess.appendChild(accNode);
    } else {
      tdAccess.className = "text-muted text-xs";
      tdAccess.textContent = "—";
    }
    tr.appendChild(tdAccess);

    // 6. KEV / EPSS
    const tdKevEpss = document.createElement("td");
    tdKevEpss.dataset.col = "kev_epss";
    if (item.is_kev) {
      const kevBadge = document.createElement("span");
      kevBadge.className = "badge kev-badge me-1";
      kevBadge.title = "CISA Known Exploited Vulnerability";
      kevBadge.textContent = "KEV";
      tdKevEpss.appendChild(kevBadge);
    }
    if (item.epss_score != null) {
      const epssWrap = document.createElement("span");
      epssWrap.className = "font-monospace";
      epssWrap.innerHTML = window.epssBadgeHtml(item.epss_score, { bare: true });
      tdKevEpss.appendChild(epssWrap);
    }
    if (!item.is_kev && item.epss_score == null) {
      tdKevEpss.className = "text-muted text-xs";
      tdKevEpss.textContent = "—";
    }
    tr.appendChild(tdKevEpss);

    // 7. Description
    const tdDesc = document.createElement("td");
    const descText = item.description || "";
    const sumLine = document.createElement("div");
    sumLine.style.cssText = "font-weight:500;cursor:pointer";
    let firstSentence = descText.split(/(?<=[.?!])\s+/)[0] || descText;
    if (firstSentence.length > 110) firstSentence = firstSentence.slice(0, 110) + "…";
    sumLine.textContent = firstSentence || "No description provided.";
    sumLine.addEventListener("click", () => {
      if (typeof window.openCveDetail === "function") {
        window.openCveDetail(item.cve_id);
      }
    });
    tdDesc.appendChild(sumLine);

    if (descText && descText !== firstSentence) {
      const descLine = document.createElement("div");
      descLine.style.cssText = "color:var(--text-muted);font-size:var(--text-xs);"
        + "line-height:1.3;margin-top:2px;display:-webkit-box;"
        + "-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden;cursor:pointer";
      descLine.textContent = descText;
      descLine.addEventListener("click", () => {
        if (typeof window.openCveDetail === "function") {
          window.openCveDetail(item.cve_id);
        }
      });
      tdDesc.appendChild(descLine);
    }
    if (descText) {
      tdDesc.title = descText;
    }

    const affList = Array.isArray(item.affected_products) ? item.affected_products : [];
    const cweList = Array.isArray(item.cwe_ids) ? item.cwe_ids.filter(Boolean) : [];
    if (affList.length > 0 || cweList.length > 0) {
      const tagRow = document.createElement("div");
      tagRow.className = "feed-tag-row";
      affList.slice(0, 3).forEach(prod => {
        const prodBadge = document.createElement("span");
        prodBadge.className = "prod-row-pill";
        prodBadge.title = "Affected vendor/product";
        prodBadge.textContent = prod;
        tagRow.appendChild(prodBadge);
      });
      cweList.slice(0, 3).forEach(c => {
        const cweBadge = document.createElement("span");
        cweBadge.className = "cwe-row-pill";
        cweBadge.title = "Weakness enumeration";
        cweBadge.textContent = c;
        tagRow.appendChild(cweBadge);
      });
      tdDesc.appendChild(tagRow);
    }
    tr.appendChild(tdDesc);

    // 8. Published
    const tdPub = document.createElement("td");
    tdPub.dataset.col = "published";
    tdPub.className = "text-xs text-muted";
    tdPub.textContent = window.formatRelativeTime(item.published_date);
    if (item.published_date) {
      tdPub.title = window.formatIsoDate(item.published_date);
    }
    tr.appendChild(tdPub);

    // 9. Action (Ignore button)
    const tdAct = document.createElement("td");
    tdAct.className = "ignore-col text-end pe-3";
    const ignBtn = document.createElement("button");
    ignBtn.type = "button";
    ignBtn.className = "btn btn-sm btn-link text-muted p-0 text-xs";
    ignBtn.textContent = "Ignore";
    ignBtn.title = "Ignore CVE";
    ignBtn.addEventListener("click", (e) => {
      e.preventDefault();
      e.stopPropagation();
      ignoreCve(item.cve_id);
    });
    tdAct.appendChild(ignBtn);
    tr.appendChild(tdAct);

    frag.appendChild(tr);
  });

  tbody.appendChild(frag);
}

async function loadFeed() {
  const p = _getFilterParams();
  p.set("page", _state.page);
  p.set("page_size", _state.page_size);

  const tbody = document.getElementById("kernels-tbody");
  const summaryEl = document.getElementById("kernels-summary");
  const filterCountEl = document.getElementById("kernels-filter-count");
  const seq = ++_feedSeq;
  _showSkeletonTable(tbody, 10);

  const res = await api("/api/kernels?" + p.toString());
  if (seq !== _feedSeq) return;
  if (!res.ok) {
    tbody.innerHTML = '<tr><td colspan="9" class="text-center text-danger py-4">Failed to load kernel CVEs.</td></tr>';
    return;
  }
  const data = await res.json();

  _totalMatchingCount = data.total || 0;
  if (data.total === 0) {
    if (summaryEl) summaryEl.textContent = "0 CVEs";
    if (filterCountEl) filterCountEl.textContent = "0 CVEs";
  } else {
    const start = (data.page - 1) * _state.page_size + 1;
    const end = start + data.items.length - 1;
    const word = data.total === 1 ? "CVE" : "CVEs";
    if (summaryEl) summaryEl.textContent = start + "–" + end + " of " + data.total.toLocaleString() + " " + word + " · page " + data.page;
    if (filterCountEl) filterCountEl.textContent = data.total.toLocaleString() + " " + word;
  }

  _lastItems = data.items || [];
  _renderTable(_lastItems, tbody);
  _updateSelectedCount();

  window.renderPagination("kernels-pagination", data, {
    scrollTop: true,
    hideIfSingle: false,
    onPage: (pg) => { _state.page = pg; loadFeed(); },
  });
}

function reload() {
  clearSelection();
  _state.page = 1;
  savePrefs();
  loadStats();
  loadFeed();
}

// ── Init ───────────────────────────────────────────────────────────────────

function _applyCardCollapse(collapsed) {
  const body    = document.getElementById("kernel-card-body");
  const chevron = document.getElementById("kernel-chevron");
  if (!body || !chevron) return;
  body.style.display      = collapsed ? "none" : "";
  chevron.style.transform = collapsed ? "rotate(-90deg)" : "";
}

document.addEventListener("DOMContentLoaded", () => {
  const collapsed = localStorage.getItem(_COLLAPSE_KEY()) === "1";
  _applyCardCollapse(collapsed);

  document.getElementById("kernel-card-header").addEventListener("click", (e) => {
    if (e.target.closest("#kernel-filter-btn")) return;
    const next = localStorage.getItem(_COLLAPSE_KEY()) !== "1";
    localStorage.setItem(_COLLAPSE_KEY(), next ? "1" : "0");
    _applyCardCollapse(next);
  });

  _loadSelection();
  restorePrefs();
  renderKernelPills();
  reload();
  fetchIgnored();

  document.getElementById("kernel-add-btn").addEventListener("click", () => addKernel());
  document.getElementById("kernel-filter-btn").addEventListener("click", () => {
    if (_focusedKernel) {
      _focusedKernel = null;
      renderKernelPills();
      reload();
    } else if (_selectedKernels.length < KERNEL_CATALOG.length) {
      _selectedKernels = KERNEL_CATALOG.map(c => c.key);
      _saveSelection();
      renderKernelPills();
      reload();
    }
  });

  const selectAllCb = document.getElementById("select-all-cb");
  if (selectAllCb) {
    selectAllCb.addEventListener("change", function () {
      if (!this.checked) {
        _selected.clear();
        _selectAllPages = false;
        document.querySelectorAll(".cve-select-cb").forEach(cb => { cb.checked = false; });
        _updateSelectedCount();
        return;
      }
      document.querySelectorAll(".cve-select-cb").forEach(cb => {
        cb.checked = true;
        _selected.add(cb.dataset.cveId);
      });
      _updateSelectedCount();
    });
  }

  document.getElementById("bulk-ignore-btn").addEventListener("click", () => {
    if (_selectAllPages) {
      bulkIgnoreByFilter();
    } else {
      bulkIgnoreCves(Array.from(_selected));
    }
  });

  const bulkClearBtn = document.getElementById("bulk-clear-btn");
  if (bulkClearBtn) bulkClearBtn.addEventListener("click", clearSelection);

  const bulkExportBtn = document.getElementById("bulk-export-btn");
  if (bulkExportBtn) {
    bulkExportBtn.addEventListener("click", () => {
      document.getElementById("export-btn").click();
    });
  }

  let _shiftAnchor = null;
  const tbody = document.getElementById("kernels-tbody");
  tbody.addEventListener("click", e => {
    const cb = e.target.closest(".cve-select-cb");
    if (!cb) return;
    const applyCb = (el) => {
      if (el.checked) _selected.add(el.dataset.cveId);
      else _selected.delete(el.dataset.cveId);
    };
    if (e.shiftKey && _shiftAnchor && _shiftAnchor !== cb && document.body.contains(_shiftAnchor)) {
      const all = Array.from(document.querySelectorAll(".cve-select-cb"));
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
    if (e.target.classList.contains("cve-select-cb")) _updateSelectedCount();
  });

  const clearBtn = document.getElementById("clear-filters-btn");
  if (clearBtn) clearBtn.addEventListener("click", clearFilters);

  // Column visibility toggle
  (function () {
    const STORE_KEY = "kernels_col_vis";
    const table = document.getElementById("kernels-table");
    const menu = document.getElementById("kernels-col-menu");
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

  document.getElementById("all-time-toggle").addEventListener("change", () => {
    updateSinceInput();
    reload();
  });
  document.getElementById("kernels-since").addEventListener("change", reload);
  document.getElementById("kernels-refresh-btn").addEventListener("click", reload);
  document.getElementById("export-btn").addEventListener("click", async () => {
    if (_selected.size > 0 && !_selectAllPages) {
      const res = await api("/api/export/kernels/selected", {
        method: "POST",
        body: JSON.stringify({ ids: Array.from(_selected) }),
      });
      if (!res.ok) { toast("Export failed", "danger"); return; }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url; a.download = "kernel_cves.csv";
      document.body.appendChild(a); a.click();
      setTimeout(() => { URL.revokeObjectURL(url); a.remove(); }, 100);
    } else {
      const fp = _getFilterParams();
      window.location.href = "/api/export/kernels?" + fp.toString();
    }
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
