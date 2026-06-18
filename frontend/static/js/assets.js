// Asset list + create. Pulls criticality and asset_type taxonomies for dropdowns,
// runs server-side pagination, and handles the resolution preview flow.

let _state = { page: 1, page_size: 25, sort_by: null, sort_dir: "asc" };
let _assetSeq = 0;
const ASSETS_SORT_KEY = "u" + window._uid + "_assets_sort";

function saveSort() {
  localStorage.setItem(ASSETS_SORT_KEY, JSON.stringify({ sort_by: _state.sort_by, sort_dir: _state.sort_dir }));
}

function restoreSort() {
  try {
    const v = JSON.parse(localStorage.getItem(ASSETS_SORT_KEY) || "{}");
    if (v.sort_by !== undefined) { _state.sort_by = v.sort_by; _state.sort_dir = v.sort_dir || "asc"; }
  } catch (_) {}
}
let _selectedAssets = new Set();

function updateAssetBulkBar() {
  const bar = document.getElementById("asset-bulk-bar");
  const count = document.getElementById("asset-bulk-count");
  const empty = _selectedAssets.size === 0;
  bar.classList.toggle("d-none", empty);
  bar.classList.toggle("d-flex", !empty);
  if (!empty) count.textContent = _selectedAssets.size + " selected";

  // Show delete button only when viewing decommissioned assets
  const deleteBtn = document.getElementById("asset-bulk-delete-btn");
  const decommBtn = document.getElementById("asset-bulk-decommission-btn");
  if (deleteBtn) {
    const isDecommView = document.getElementById("filter-status").value === "decommissioned";
    deleteBtn.classList.toggle("d-none", !isDecommView);
    decommBtn.classList.toggle("d-none", isDecommView);
  }
}

function syncAssetSelectAll() {
  const all = document.querySelectorAll(".asset-row-check");
  const hdr = document.getElementById("asset-select-all");
  if (!hdr || !all.length) return;
  const checkedCount = [...all].filter(c => c.checked).length;
  hdr.checked = checkedCount === all.length;
  hdr.indeterminate = checkedCount > 0 && checkedCount < all.length;
}

function clearAssetSelection() {
  _selectedAssets.clear();
  document.querySelectorAll(".asset-row-check").forEach(cb => cb.checked = false);
  document.getElementById("asset-select-all").checked = false;
  updateAssetBulkBar();
}

async function loadTaxonomies() {
  // Public listing of active taxonomy values is exposed via the admin endpoint;
  // for non-admins we rely on what the dashboard knows. Falling back to fixed lists.
  const fallbackCrit = [
    { code: "critical", label: "Critical" },
    { code: "high", label: "High" },
    { code: "medium", label: "Medium" },
    { code: "low", label: "Low" },
  ];
  const fallbackType = [
    { code: "server", label: "Server" }, { code: "application", label: "Application" },
    { code: "network_device", label: "Network Device" }, { code: "database", label: "Database" },
    { code: "endpoint", label: "Endpoint" }, { code: "container", label: "Container" },
    { code: "cloud_service", label: "Cloud Service" },
  ];
  fillSelect("filter-criticality", fallbackCrit, "All criticalities");
  fillSelect("new-asset-form criticality_code", fallbackCrit, "—", true);
  fillSelect("new-asset-form asset_type_code", fallbackType, "—", true);

  // Load tags for filter dropdown
  const tagRes = await api("/api/assets/tags");
  if (tagRes.ok) {
    const tags = await tagRes.json();
    const sel = document.getElementById("filter-tag");
    tags.forEach(t => {
      const o = document.createElement("option");
      o.value = t; o.textContent = t;
      sel.appendChild(o);
    });
  }
}

function fillSelect(id, items, blankLabel, byName) {
  let el;
  if (byName) {
    const [formId, name] = id.split(" ");
    el = document.querySelector("#" + formId + " [name='" + name + "']");
  } else {
    el = document.getElementById(id);
  }
  if (!el) return;
  const current = el.value;
  el.innerHTML = "";
  if (blankLabel) {
    const o = document.createElement("option");
    o.value = ""; o.textContent = blankLabel;
    el.appendChild(o);
  }
  items.forEach(i => {
    const o = document.createElement("option");
    o.value = i.code; o.textContent = i.label;
    el.appendChild(o);
  });
  if (current) el.value = current;
}

function riskBadge(score) {
  if (!score) return '<span class="text-muted">—</span>';
  const cls = score >= 30 ? "danger" : score >= 10 ? "warning" : "success";
  return '<span class="badge bg-' + cls + '">' + score + '</span>';
}

function _showAssetSkeleton() {
  const tbody = document.querySelector("#assets-table tbody");
  if (!tbody) return;
  // Widths roughly tracking the real columns (checkbox / vendor / product /
  // version / type / tags / hostname / criticality / risk / status / actions).
  const widths = ["18px","92px","110px","60px","48px","70px","100px","68px","36px","52px","32px"];
  tbody.replaceChildren();
  for (let i = 0; i < 8; i++) {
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

async function loadAssets() {
  const q = document.getElementById("filter-q").value;
  const crit = document.getElementById("filter-criticality").value;
  const status = document.getElementById("filter-status").value;
  const tag = document.getElementById("filter-tag").value;
  const params = new URLSearchParams({
    page: _state.page, page_size: _state.page_size,
  });
  if (q) params.set("q", q);
  if (crit) params.set("criticality", crit);
  if (status) params.set("status", status);
  if (tag) params.set("tag", tag);
  if (_state.sort_by) { params.set("sort_by", _state.sort_by); params.set("sort_dir", _state.sort_dir); }

  _showAssetSkeleton();
  const mySeq = ++_assetSeq;
  const res = await api("/api/assets?" + params);
  if (!res.ok) return;
  const data = await res.json();
  if (mySeq !== _assetSeq) return;

  const tbody = document.querySelector("#assets-table tbody");
  tbody.innerHTML = "";
  _selectedAssets.clear();
  updateAssetBulkBar();
  data.items.forEach(a => {
    const tr = document.createElement("tr");
    tr.innerHTML =
      "<td><input type='checkbox' class='form-check-input asset-row-check' data-id='" + a.id + "'></td>" +
      "<td>" + escapeHtml(a.vendor) + "</td>" +
      "<td>" + escapeHtml(a.product) + "</td>" +
      "<td>" + escapeHtml(a.version_friendly) + (a.version_friendly !== a.version_nvd
        ? ' <span class="text-muted small">(' + escapeHtml(a.version_nvd) + ")</span>" : "") + "</td>" +
      "<td data-col='type'><span class='badge bg-light text-dark'>" + a.version_type + "</span></td>" +
      "<td data-col='tags'>" + (a.tags && a.tags.length ? a.tags.map(t => "<span class='badge bg-secondary me-1'>" + escapeHtml(t) + "</span>").join("") : "—") + "</td>" +
      "<td data-col='hostname'>" + escapeHtml(a.hostname || "") + "</td>" +
      "<td data-col='criticality'>" + (a.criticality_code || "—") + "</td>" +
      "<td data-col='risk'>" + riskBadge(a.risk_score) + "</td>" +
      "<td>" + (a.status === "active"
        ? '<span class="badge bg-success">active</span>'
        : '<span class="badge bg-secondary">' + a.status + "</span>") + "</td>" +
      "<td><a class='btn btn-sm btn-outline-primary' href='/assets/" + a.id + "'>View</a></td>";
    tr.querySelector(".asset-row-check").addEventListener("change", (e) => {
      const id = parseInt(e.target.dataset.id);
      if (e.target.checked) _selectedAssets.add(id); else _selectedAssets.delete(id);
      updateAssetBulkBar();
      syncAssetSelectAll();
    });
    tbody.appendChild(tr);
  });

  if (!data.items.length) {
    const hasFilters = document.getElementById("filter-q").value.trim()
      || document.getElementById("filter-tag").value
      || document.getElementById("filter-criticality").value
      || document.getElementById("filter-status").value !== "active";
    if (hasFilters) {
      window.renderEmptyState(tbody, {
        icon: "search",
        title: "No assets match your filters",
        sub: "Try adjusting the search or filter criteria",
        cta: { label: "Clear filters", variant: "outline-secondary",
               onClick: clearAssetFilters },
        colspan: 11,
      });
    } else {
      window.renderEmptyState(tbody, {
        icon: "inbox",
        title: "No assets yet",
        sub: "Import a CSV or add assets one by one to start tracking vulnerabilities",
        ctas: [
          { label: "Add asset", variant: "primary",
            dataset: { bsToggle: "modal", bsTarget: "#new-asset-modal" } },
          { label: "Import CSV", variant: "outline-secondary",
            onClick: () => document.getElementById("import-btn")?.click() },
        ],
        colspan: 11,
      });
    }
  }

  const summary = document.getElementById("assets-summary");
  if (data.total === 0) {
    summary.textContent = "0 assets";
  } else {
    const start = (data.page - 1) * data.page_size + 1;
    const end = start + data.items.length - 1;
    summary.textContent = start + "–" + end + " of " + data.total + " asset(s) · page " + data.page;
  }

  window.renderPagination("assets-pagination", data, {
    hideIfSingle: false,
    onPage: (p) => { _state.page = p; loadAssets(); },
    scrollTop: true,
  });
  updateSortHeaders();
}

function clearAssetFilters() {
  document.getElementById("filter-q").value = "";
  document.getElementById("filter-tag").value = "";
  document.getElementById("filter-criticality").value = "";
  document.getElementById("filter-status").value = "active";
  _state.page = 1;
  loadAssets();
}

function updateSortHeaders() {
  document.querySelectorAll("#assets-table th.sortable").forEach(th => {
    th.classList.remove("sort-asc", "sort-desc");
    if (th.dataset.sort === _state.sort_by) {
      th.classList.add(_state.sort_dir === "desc" ? "sort-desc" : "sort-asc");
    }
  });
}

async function detectResolution() {
  const f = document.getElementById("new-asset-form");
  const params = new URLSearchParams({
    vendor: f.vendor.value, product: f.product.value, version: f.version_friendly.value,
  });
  const res = await api("/api/assets/preview/version-resolution?" + params);
  if (!res.ok) { toast("Detection failed", "danger"); return; }
  const d = await res.json();
  document.getElementById("resolution-block").classList.remove("d-none");
  f.version_nvd_display.value = d.nvd;
  if (d.cpe_string && !f.cpe_string.value) f.cpe_string.value = d.cpe_string;

  const sug = document.getElementById("cpe-suggestions");
  sug.innerHTML = "";
  if (d.suggestions && d.suggestions.length) {
    sug.innerHTML = "<div class='small text-muted mb-1'>Suggestions (click to apply):</div>";
    d.suggestions.forEach(s => {
      const div = document.createElement("div");
      div.className = "cpe-suggestion border rounded px-2 py-1 mb-1 small";
      div.innerHTML = "<code>" + escapeHtml(s.cpe_prefix) + "</code> "
        + "<span class='text-muted'>" + escapeHtml((s.titles && s.titles[0]) || "") + "</span>";
      div.addEventListener("click", () => {
        f.cpe_string.value = s.cpe_prefix + ":" + d.nvd + ":*:*:*:*:*:*:*";
      });
      sug.appendChild(div);
    });
  }
}

async function saveAsset() {
  const f = document.getElementById("new-asset-form");
  const msg = document.getElementById("new-asset-msg");
  msg.classList.add("d-none");
  const body = {
    vendor: f.vendor.value, product: f.product.value,
    version_friendly: f.version_friendly.value,
    version_type: f.version_type.value,
    hostname: f.hostname.value || null,
    ip_address: f.ip_address.value || null,
    asset_type_code: f.asset_type_code.value || null,
    criticality_code: f.criticality_code.value || null,
    cpe_string: f.cpe_string.value || null,
    notes: f.notes.value || null,
    tags: [],
  };
  const res = await api("/api/assets", { method: "POST", body: JSON.stringify(body) });
  if (res.ok) {
    bootstrap.Modal.getInstance(document.getElementById("new-asset-modal")).hide();
    f.reset();
    document.getElementById("resolution-block").classList.add("d-none");
    toast("Asset created", "success");
    loadAssets();
  } else {
    const data = await res.json().catch(() => ({}));
    msg.className = "alert alert-danger mt-3";
    msg.textContent = (data.detail && (data.detail.msg || data.detail)) || "Failed";
    msg.classList.remove("d-none");
  }
}

document.addEventListener("DOMContentLoaded", () => {
  restoreSort();
  loadTaxonomies().then(loadAssets);

  document.getElementById("asset-select-all").addEventListener("change", async (e) => {
    if (!e.target.checked) {
      _selectedAssets.clear();
      document.querySelectorAll(".asset-row-check").forEach(cb => cb.checked = false);
      updateAssetBulkBar();
      return;
    }
    // Fetch all matching IDs across all pages
    const p = new URLSearchParams();
    const q = document.getElementById("filter-q").value.trim();
    const tag = document.getElementById("filter-tag").value;
    const crit = document.getElementById("filter-criticality").value;
    const status = document.getElementById("filter-status").value;
    if (q) p.set("q", q);
    if (tag) p.set("tag", tag);
    if (crit) p.set("criticality", crit);
    if (status) p.set("status", status);
    const res = await api("/api/assets/all-ids?" + p);
    if (!res.ok) { e.target.checked = false; return; }
    const data = await res.json();
    data.ids.forEach(id => _selectedAssets.add(id));
    document.querySelectorAll(".asset-row-check").forEach(cb => cb.checked = true);
    updateAssetBulkBar();
  });

  document.getElementById("asset-bulk-clear-btn").addEventListener("click", clearAssetSelection);

  // Shared danger-confirm modal wiring
  let _pendingDangerAction = null;
  document.getElementById("asset-danger-confirm-btn").addEventListener("click", async () => {
    bootstrap.Modal.getInstance(document.getElementById("asset-danger-confirm-modal")).hide();
    if (_pendingDangerAction) { await _pendingDangerAction(); _pendingDangerAction = null; }
  });

  function showDangerConfirm(title, msg, action) {
    _pendingDangerAction = action;
    document.getElementById("asset-danger-confirm-title").textContent = title;
    document.getElementById("asset-danger-confirm-msg").textContent = msg;
    bootstrap.Modal.getOrCreateInstance(document.getElementById("asset-danger-confirm-modal")).show();
  }

  document.getElementById("asset-bulk-decommission-btn").addEventListener("click", () => {
    if (!_selectedAssets.size) return;
    showDangerConfirm(
      "Decommission assets",
      "Decommission " + _selectedAssets.size + " selected asset(s)? They will no longer be scanned.",
      async () => {
        const res = await api("/api/assets/bulk-decommission", {
          method: "POST", body: JSON.stringify({ ids: [..._selectedAssets] }),
        });
        const d = await res.json().catch(() => ({}));
        if (res.ok) { toast(d.message || "Decommissioned", "success"); clearAssetSelection(); _state.page = 1; loadAssets(); }
        else toast(d.detail || "Failed", "danger");
      }
    );
  });

  const deleteBulkBtn = document.getElementById("asset-bulk-delete-btn");
  if (deleteBulkBtn) {
    deleteBulkBtn.addEventListener("click", () => {
      if (!_selectedAssets.size) return;
      showDangerConfirm(
        "Delete permanently",
        "Permanently delete " + _selectedAssets.size + " decommissioned asset(s)? This removes all CVE matches and version history. This cannot be undone.",
        async () => {
          const res = await api("/api/assets/bulk-delete", {
            method: "POST", body: JSON.stringify({ ids: [..._selectedAssets] }),
          });
          const d = await res.json().catch(() => ({}));
          if (res.ok) { toast(d.message || "Deleted", "success"); clearAssetSelection(); _state.page = 1; loadAssets(); }
          else toast(d.detail || "Failed", "danger");
        }
      );
    });
  }

  // CPE typeahead in the New Asset modal
  wireCpeTypeahead({
    searchInput: document.getElementById("new-cpe-search"),
    resultsEl:   document.getElementById("new-cpe-results"),
    onPick: ({ vendor, product, cpe_prefix }) => {
      const f = document.getElementById("new-asset-form");
      f.vendor.value = vendor;
      f.product.value = product;
      f.cpe_string.value = cpe_prefix;
    },
  });
  let timer;
  ["filter-q", "filter-criticality", "filter-status", "filter-tag"].forEach(id => {
    document.getElementById(id).addEventListener("input", () => {
      clearTimeout(timer);
      timer = setTimeout(() => { _state.page = 1; loadAssets(); }, 250);
      if (id === "filter-status") updateAssetBulkBar();
    });
  });
  document.querySelectorAll("#assets-table th.sortable").forEach(th => {
    th.addEventListener("click", () => {
      const col = th.dataset.sort;
      if (_state.sort_by === col) {
        _state.sort_dir = _state.sort_dir === "asc" ? "desc" : "asc";
      } else {
        _state.sort_by = col;
        _state.sort_dir = "asc";
      }
      saveSort();
      _state.page = 1;
      loadAssets();
    });
  });

  // Bulk add component
  let _bulkCompCpePrefix = null;

  function updateBulkCompPreview() {
    const ver = document.getElementById("bulk-comp-version").value.trim();
    const previewEl = document.getElementById("bulk-comp-cpe-preview");
    const previewText = document.getElementById("bulk-comp-cpe-preview-text");
    if (_bulkCompCpePrefix && ver) {
      previewText.textContent = _bulkCompCpePrefix + ":" + ver + ":*:*:*:*:*:*:*";
      previewEl.classList.remove("d-none");
    } else {
      previewEl.classList.add("d-none");
    }
  }

  wireCpeTypeahead({
    searchInput: document.getElementById("bulk-comp-cpe-search"),
    resultsEl:   document.getElementById("bulk-comp-cpe-results"),
    onPick: ({ vendor, product, cpe_prefix }) => {
      _bulkCompCpePrefix = cpe_prefix;
      document.getElementById("bulk-comp-cpe-search").value = product.replace(/_/g, " ");
      const labelEl = document.getElementById("bulk-comp-label");
      if (!labelEl.value) labelEl.value = product.replace(/_/g, " ");
      document.getElementById("bulk-comp-version").focus();
      updateBulkCompPreview();
    },
  });

  document.getElementById("bulk-comp-version").addEventListener("input", updateBulkCompPreview);

  document.getElementById("asset-bulk-add-comp-btn").addEventListener("click", () => {
    _bulkCompCpePrefix = null;
    document.getElementById("bulk-comp-cpe-search").value = "";
    document.getElementById("bulk-comp-version").value = "";
    document.getElementById("bulk-comp-label").value = "";
    document.getElementById("bulk-comp-version-type").value = "semantic";
    document.getElementById("bulk-comp-cpe-preview").classList.add("d-none");
    document.getElementById("bulk-comp-msg").classList.add("d-none");
    new bootstrap.Modal(document.getElementById("bulk-comp-modal")).show();
  });

  document.getElementById("bulk-comp-save-btn").addEventListener("click", async () => {
    const version = document.getElementById("bulk-comp-version").value.trim();
    const label = document.getElementById("bulk-comp-label").value.trim();
    const vtype = document.getElementById("bulk-comp-version-type").value;
    const msgEl = document.getElementById("bulk-comp-msg");

    if (!_bulkCompCpePrefix) {
      toast("Search and select a software from the dropdown first", "warning"); return;
    }
    if (!version) {
      toast("Enter the version number", "warning"); return;
    }
    const cpe = _bulkCompCpePrefix + ":" + version + ":*:*:*:*:*:*:*";
    const displayLabel = label || document.getElementById("bulk-comp-cpe-search").value.trim() + " " + version;

    const res = await api("/api/assets/bulk-add-component", {
      method: "POST",
      body: JSON.stringify({ ids: [..._selectedAssets], cpe_string: cpe, version_type: vtype, label: displayLabel }),
    });
    const d = await res.json().catch(() => ({}));
    if (res.ok) {
      bootstrap.Modal.getInstance(document.getElementById("bulk-comp-modal")).hide();
      toast(d.message || "Component added", "success");
      clearAssetSelection();
    } else {
      msgEl.className = "alert alert-danger";
      msgEl.textContent = d.detail || "Failed";
      msgEl.classList.remove("d-none");
    }
  });

  document.getElementById("detect-btn").addEventListener("click", detectResolution);
  document.getElementById("save-asset-btn").addEventListener("click", saveAsset);

  // Import CSV
  document.getElementById("import-btn").addEventListener("click", () => {
    new bootstrap.Modal(document.getElementById("import-modal")).show();
  });

  document.getElementById("import-submit-btn").addEventListener("click", async () => {
    const fileInput = document.getElementById("import-file");
    const resultEl = document.getElementById("import-result");
    if (!fileInput.files.length) { toast("Select a CSV file first", "warning"); return; }
    const formData = new FormData();
    formData.append("file", fileInput.files[0]);
    const res = await api("/api/assets/import", {
      method: "POST",
      body: formData,
    });
    const data = await res.json().catch(() => ({}));
    resultEl.className = res.ok ? "alert alert-success" : "alert alert-danger";
    resultEl.innerHTML = res.ok
      ? "<strong>Done:</strong> " + data.created + " created"
        + (data.duplicates ? ", " + data.duplicates + " duplicate(s) skipped" : "")
        + (data.skipped ? ", " + data.skipped + " row(s) failed" : "") + "."
        + (data.errors && data.errors.length ? "<br><small class='text-danger'>" + data.errors.join("<br>") + "</small>" : "")
      : "Import failed: " + (data.detail || "unknown error") + ".";
    resultEl.classList.remove("d-none");
    if (res.ok && data.created > 0) loadAssets();
  });

  // Column visibility toggle
  (function () {
    const STORE_KEY = "assets_col_vis";
    const table = document.getElementById("assets-table");
    const menu = document.getElementById("assets-col-menu");
    if (!table || !menu) return;

    function applyVisibility(col, visible) {
      table.classList.toggle("hide-col-" + col, !visible);
    }
    function save() {
      const state = {};
      menu.querySelectorAll("input[data-col]").forEach(cb => { state[cb.dataset.col] = cb.checked; });
      localStorage.setItem(STORE_KEY, JSON.stringify(state));
    }
    function load() {
      try {
        const state = JSON.parse(localStorage.getItem(STORE_KEY) || "{}");
        menu.querySelectorAll("input[data-col]").forEach(cb => {
          if (cb.dataset.col in state) cb.checked = state[cb.dataset.col];
          applyVisibility(cb.dataset.col, cb.checked);
        });
      } catch (_) {}
    }
    menu.querySelectorAll("input[data-col]").forEach(cb => {
      cb.addEventListener("change", () => { applyVisibility(cb.dataset.col, cb.checked); save(); });
    });
    load();
  })();

  window._onScanComplete = function () { loadAssets(); };
});
