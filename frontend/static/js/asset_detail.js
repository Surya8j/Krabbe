const ASSET_ID = parseInt(document.getElementById("asset-id").value, 10);
let _currentMatchId = null;
let _matchPage = 1;
const _MATCH_PAGE_SIZE = 50;


let _currentAsset = null;
let _compCounts = {};

async function loadAsset() {
  const res = await api("/api/assets/" + ASSET_ID);
  if (!res.ok) return;
  const a = await res.json();
  _currentAsset = a;
  const assetTitle = a.vendor + " " + a.product + " " + a.version_friendly + (a.hostname ? " @ " + a.hostname : "");
  document.getElementById("asset-title").textContent = assetTitle;
  if (window.setBreadcrumb) {
    window.setBreadcrumb([{label: "Assets", href: "/assets"}, {label: assetTitle}]);
  }
  const html =
    "<dl class='asset-detail-grid'>" +
    detail("Vendor", escapeHtml(a.vendor || "")) + detail("Product", escapeHtml(a.product || "")) +
    detail("Version", escapeHtml(a.version_friendly || "")) + detail("NVD ver.", escapeHtml(a.version_nvd || "")) +
    detail("Ver. type", escapeHtml(a.version_type || "")) + detail("Hostname", escapeHtml(a.hostname || "—")) +
    detail("IP", escapeHtml(a.ip_address || "—")) + detail("Asset type", escapeHtml(a.asset_type_code || "—")) +
    detail("Criticality", escapeHtml(a.criticality_code || "—")) + detail("Status", escapeHtml(a.status || "")) +
    detailFull("CPE", a.cpe_string ? "<code class='small'>" + escapeHtml(a.cpe_string) + "</code>" : "<em>not set</em>") +
    detailFull("Notes", escapeHtml(a.notes || "—")) +
    detailFull("Tags", (a.tags && a.tags.length)
      ? a.tags.map(t => "<span class='badge bg-secondary me-1'>" + escapeHtml(t) + "</span>").join("")
      : "—") +
    "</dl>";
  document.getElementById("asset-details").innerHTML = html;
  const decommBtn = document.getElementById("decommission-btn");
  const reactivateBtn = document.getElementById("reactivate-btn");
  const rescanBtn = document.getElementById("rescan-btn");
  const isDecomm = a.status === "decommissioned";
  if (decommBtn) decommBtn.classList.toggle("d-none", isDecomm);
  if (reactivateBtn) reactivateBtn.classList.toggle("d-none", !isDecomm);
  if (rescanBtn) rescanBtn.classList.toggle("d-none", isDecomm);
  renderComponents(a.secondary_cpes || []);
}

function renderComponents(cpes) {
  const tbody = document.getElementById("components-tbody");
  const emptyRow = document.getElementById("components-empty-row");
  // Remove existing data rows (not the empty row)
  tbody.querySelectorAll("tr.comp-row").forEach(r => r.remove());

  if (!cpes.length) {
    emptyRow.classList.remove("d-none");
    return;
  }
  emptyRow.classList.add("d-none");

  cpes.forEach((c, i) => {
    const tr = document.createElement("tr");
    tr.className = "comp-row";
    tr.innerHTML =
      "<td class='small fw-semibold'>" + escapeHtml(c.label || "—") + "</td>" +
      "<td class='small'><code style='font-size:0.75rem'>" + escapeHtml(c.cpe_string) + "</code></td>" +
      "<td class='small text-muted'>" + escapeHtml(c.version_type || "semantic") + "</td>" +
      "<td class='small comp-vuln-count' data-label='" + escapeHtml(c.label || "") + "'>—</td>" +
      "<td><button class='btn btn-sm btn-outline-danger py-0 px-1 comp-del-btn' data-i='" + i + "'>✕</button></td>";
    tbody.insertBefore(tr, emptyRow);
  });
  applyCompCounts();

  tbody.querySelectorAll(".comp-del-btn").forEach(btn => {
    btn.addEventListener("click", async () => {
      btn.disabled = true;
      const idx = parseInt(btn.dataset.i, 10);
      const updated = (_currentAsset.secondary_cpes || []).filter((_, i) => i !== idx);
      await saveSecondaryComponents(updated);
      btn.disabled = false;
    });
  });
}

async function saveSecondaryComponents(cpes) {
  const res = await api("/api/assets/" + ASSET_ID, {
    method: "PUT",
    body: JSON.stringify({ secondary_cpes: cpes }),
  });
  if (res.ok) {
    const a = await res.json();
    _currentAsset = a;
    renderComponents(a.secondary_cpes || []);
    toast("Components updated — scanning for CVE matches…", "info");
    const scanRes = await api("/api/assets/" + ASSET_ID + "/rescan", { method: "POST" });
    if (scanRes.ok) {
      const sd = await scanRes.json();
      toast("Scan complete — " + (sd.message || "done"), "success");
    } else {
      toast("Saved. Re-check to update CVE counts.", "warning");
    }
    _compCounts = {};
    await Promise.all([loadMatches(), loadSevSummary()]);
  } else {
    const d = await res.json().catch(() => ({}));
    toast(d.detail || "Failed to save", "danger");
  }
}

function detail(label, value) {
  return "<dt>" + label + "</dt><dd>" + value + "</dd>";
}
function detailFull(label, value) {
  return "<dt>" + label + "</dt><dd class='full'>" + value + "</dd>";
}

async function loadHistory() {
  const res = await api("/api/assets/" + ASSET_ID + "/history");
  if (!res.ok) return;
  const rows = await res.json();
  const tbody = document.querySelector("#history-table tbody");
  tbody.innerHTML = "";
  rows.forEach(h => {
    const tr = document.createElement("tr");
    tr.innerHTML =
      "<td>" + escapeHtml(h.version_friendly) + "</td>" +
      "<td class='small'>" + window.parseUtc(h.start_date).toLocaleDateString()
        + " → " + (h.end_date ? window.parseUtc(h.end_date).toLocaleDateString() : "<em>current</em>") + "</td>" +
      "<td class='small'>" + escapeHtml(h.changed_by || "") + "</td>";
    tbody.appendChild(tr);
  });
}

function _showAssetMatchSkeleton() {
  const tbody = document.querySelector("#matches-table tbody");
  if (!tbody) return;
  // CVE / Severity / KEV / Confidence / Access / Status / Detected / actions
  const widths = ["110px","52px","30px","58px","52px","60px","78px","32px"];
  tbody.replaceChildren();
  for (let i = 0; i < 6; i++) {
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

async function loadMatches() {
  const statusFilter = document.getElementById("match-status-filter").value;
  const q = document.getElementById("match-q").value.trim();
  const p = new URLSearchParams({ asset_id: ASSET_ID, page: _matchPage, page_size: _MATCH_PAGE_SIZE });
  if (statusFilter) p.set("status", statusFilter);
  if (q) p.set("q", q);
  _showAssetMatchSkeleton();
  const res = await api("/api/matches?" + p);
  if (!res.ok) return;
  const data = await res.json();
  const tbody = document.querySelector("#matches-table tbody");
  const emptyEl = document.getElementById("matches-empty");
  tbody.innerHTML = "";

  if (!data.items.length) {
    emptyEl && emptyEl.classList.remove("d-none");
    document.getElementById("matches-summary").textContent = "No vulnerabilities";
    renderMatchPag({ total: 0, page: 1, page_size: _MATCH_PAGE_SIZE });
    return;
  }
  emptyEl && emptyEl.classList.add("d-none");

  const statusLabels = { open: "Open", wip: "WIP", needs_review: "Needs review", mitigated: "Mitigated", false_positive: "False positive", accepted_risk: "Accepted risk" };
  data.items.forEach(m => {
    const tr = document.createElement("tr");
    const isComponent = m.match_type === "component_cpe_match";
    const componentBadge = isComponent
      ? " <span class='badge bg-light text-dark'>component</span>"
      : "";
    tr.innerHTML =
      "<td><a href='#' class='font-monospace text-xs fw-semibold' data-cve='" + escapeHtml(m.cve_id) + "'>"
        + escapeHtml(m.cve_id) + "</a></td>" +
      "<td>" + severityBadge(m.severity) + "</td>" +
      "<td>" + (m.is_kev ? "<span class='badge kev-badge'>KEV</span>" : "<span class='text-muted text-xs'>—</span>") + "</td>" +
      "<td>" + escapeHtml(m.match_confidence) + componentBadge + "</td>" +
      "<td>" + (window.cvssAccessBadgeHtml(m.cvss_v3_vector) || "<span class='text-muted text-xs'>—</span>") + "</td>" +
      "<td><span class='status-" + String(m.status || "").replace(/[^A-Za-z0-9_-]/g, "") + "'>" + escapeHtml(statusLabels[m.status] || m.status || "") + "</span></td>" +
      "<td class='text-xs text-muted'>" + window.parseUtc(m.detected_at).toLocaleDateString() + "</td>" +
      "<td class='text-end'><button class='btn btn-sm btn-outline-secondary py-0'>Manage</button></td>";
    tr.querySelector("button").addEventListener("click", () => openMatch(m));
    tbody.appendChild(tr);
  });

  document.getElementById("matches-summary").textContent =
    data.total + " CVE(s)" + (data.total > _MATCH_PAGE_SIZE ? " · page " + data.page : "");
  renderMatchPag(data);
}

function applyCompCounts() {
  document.querySelectorAll(".comp-vuln-count").forEach(td => {
    const n = _compCounts[td.dataset.label] || 0;
    td.textContent = n > 0 ? n : "—";
    td.classList.toggle("fw-semibold", n > 0);
    td.classList.toggle("text-danger", n > 0);
  });
}

async function loadSevSummary() {
  const [res2, compRes] = await Promise.all([
    api("/api/matches?asset_id=" + ASSET_ID + "&page=1&page_size=200"),
    api("/api/assets/" + ASSET_ID + "/component-vuln-counts"),
  ]);
  if (!res2.ok) return;
  const data = await res2.json();
  const items = [...(data.items || [])];
  if (data.total > 200) {
    const totalPages = Math.ceil(data.total / 200);
    const pagePromises = [];
    for (let p = 2; p <= totalPages; p++) {
      pagePromises.push(api("/api/matches?asset_id=" + ASSET_ID + "&page=" + p + "&page_size=200"));
    }
    const pageResponses = await Promise.all(pagePromises);
    for (const r of pageResponses) {
      if (r.ok) {
        const pd = await r.json();
        if (pd.items) items.push(...pd.items);
      }
    }
  }
  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  items.forEach(m => {
    if (
      counts[m.severity] !== undefined &&
      m.status !== "mitigated" &&
      m.status !== "accepted_risk" &&
      m.status !== "false_positive"
    )
      counts[m.severity]++;
  });

  if (compRes.ok) {
    _compCounts = await compRes.json();
    applyCompCounts();
  }

  const sevVars = { CRITICAL: "var(--sev-critical)", HIGH: "var(--sev-high)", MEDIUM: "var(--sev-medium)", LOW: "var(--sev-low)", UNKNOWN: "var(--sev-unknown)" };
  const el = document.getElementById("sev-summary");
  if (!el) return;
  el.innerHTML = Object.entries(counts)
    .filter(([, n]) => n > 0)
    .map(([s, n]) => `<span style="color:${sevVars[s] || "var(--text-muted)"};font-weight:600">${n} ${s[0]}${s.slice(1).toLowerCase()}</span>`)
    .join('<span class="text-muted">·</span>') || "";
}

function renderMatchPag(data) {
  window.renderPagination("matches-pag", data, {
    hideIfSingle: false,
    onPage: (p) => { _matchPage = p; loadMatches(); },
  });
}

async function openMatch(m) {
  _currentMatchId = m.id;
  document.getElementById("match-cve").textContent = m.cve_id;
  const f = document.getElementById("match-form");
  f.status.value = m.status;
  f.mitigation_method.value = m.mitigation_method || "";
  f.notes.value = m.notes || "";
  // Load CVE detail
  const res = await api("/api/cves/" + m.cve_id);
  let body;
  if (res.ok) {
    const c = await res.json();

    // Affected version ranges
    let affectedHtml = "";
    const rows = window.parseAffectedVersions(c.configurations).slice(0, 10);
    if (rows.length) {
      affectedHtml = "<h6 class='mt-2 mb-1 small fw-semibold'>Affected versions</h6>"
        + "<ul class='small mb-2'>"
        + rows.map(p => "<li><strong>" + escapeHtml(p.vendor + "/" + p.product) + "</strong>: "
            + p.ranges.map(r => "<code>" + escapeHtml(r) + "</code>").join(", ") + "</li>").join("")
        + "</ul>";
    }

    body = "<p class='small'>" + escapeHtml(c.description || "") + "</p>"
      + "<dl class='row small mb-1'>" +
      detail("CVSS v3", (c.cvss_v3_score ?? "—") + (c.cvss_v3_vector ? "<br><code class='small'>" + escapeHtml(c.cvss_v3_vector) + "</code>" : "")) +
      detail("Severity", severityBadge(c.severity)) +
      detail("Published", c.published_date ? window.parseUtc(c.published_date).toLocaleString() : "—") +
      "</dl>" + affectedHtml;
    if (m.needs_review_reason) {
      body = "<div class='alert alert-warning small'><strong>Note:</strong> "
        + escapeHtml(m.needs_review_reason) + "</div>" + body;
    }
  } else {
    body = "<em>Couldn't load CVE detail.</em>";
  }
  document.getElementById("match-detail-body").innerHTML = body;
  bootstrap.Modal.getOrCreateInstance(document.getElementById("match-modal")).show();
}

async function saveMatch() {
  const btn = document.getElementById("save-match-btn");
  btn.disabled = true; btn.textContent = "Saving…";
  const f = document.getElementById("match-form");
  const body = {
    status: f.status.value,
    mitigation_method: f.mitigation_method.value || null,
    notes: f.notes.value || null,
  };
  const res = await api("/api/matches/" + _currentMatchId, {
    method: "PUT", body: JSON.stringify(body),
  });
  btn.disabled = false; btn.textContent = "Save";
  if (res.ok) {
    bootstrap.Modal.getInstance(document.getElementById("match-modal")).hide();
    toast("Saved", "success");
    loadMatches(); loadSevSummary(); loadAsset();
  } else {
    const d = await res.json().catch(() => ({}));
    toast(d.detail || "Failed", "danger");
  }
}

function populateEditForm(a) {
  const f = document.getElementById("edit-asset-form");
  f.vendor.value = a.vendor || "";
  f.product.value = a.product || "";
  f.version_friendly.value = a.version_friendly || "";
  f.version_type.value = a.version_type || "semantic";
  f.hostname.value = a.hostname || "";
  f.ip_address.value = a.ip_address || "";
  f.asset_type_code.value = a.asset_type_code || "";
  f.criticality_code.value = a.criticality_code || "";
  f.cpe_string.value = a.cpe_string || "";
  f.notes.value = a.notes || "";
  f.tags.value = (a.tags || []).join(", ");
  f.change_reason.value = "";
  const searchInput = document.getElementById("edit-cpe-search");
  if (searchInput) searchInput.value = "";
  const resultsEl = document.getElementById("edit-cpe-results");
  if (resultsEl) resultsEl.classList.remove("show");
}

async function saveEdit() {
  const f = document.getElementById("edit-asset-form");
  const btn = document.getElementById("save-edit-btn");
  const msg = document.getElementById("edit-asset-msg");
  msg.classList.add("d-none");
  if (f && !f.reportValidity()) return;
  if (btn) { btn.disabled = true; btn.textContent = "Saving…"; }
  const body = {
    vendor: f.vendor.value.trim(),
    product: f.product.value.trim(),
    version_friendly: f.version_friendly.value.trim(),
    version_type: f.version_type.value,
    hostname: f.hostname.value.trim() || null,
    ip_address: f.ip_address.value.trim() || null,
    asset_type_code: f.asset_type_code.value || null,
    criticality_code: f.criticality_code.value || null,
    cpe_string: f.cpe_string.value.trim() || null,
    notes: f.notes.value || null,
    tags: f.tags.value.split(",").map(t => t.trim()).filter(Boolean),
    change_reason: f.change_reason.value.trim() || null,
  };
  let res;
  try {
    res = await api("/api/assets/" + ASSET_ID, {
      method: "PUT", body: JSON.stringify(body),
    });
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = "Save"; }
  }
  if (res.ok) {
    bootstrap.Modal.getOrCreateInstance(document.getElementById("edit-asset-modal")).hide();
    toast("Asset updated", "success");
    loadAsset(); loadHistory(); loadMatches(); loadSevSummary();
  } else {
    const d = await res.json().catch(() => ({}));
    msg.className = "alert alert-danger mt-3";
    msg.textContent = window.formatApiError ? window.formatApiError(d, "Failed") : ((d.detail && (d.detail.msg || d.detail)) || "Failed");
    msg.classList.remove("d-none");
  }
}

async function decommission() {
  bootstrap.Modal.getOrCreateInstance(document.getElementById("decomm-confirm-modal")).show();
}

async function rescan() {
  const btn = document.getElementById("rescan-btn");
  btn.disabled = true; btn.textContent = "Checking…";
  const res = await api("/api/assets/" + ASSET_ID + "/rescan", { method: "POST" });
  btn.disabled = false; btn.textContent = "Re-check";
  if (res.ok) {
    const d = await res.json();
    const countMsg = d.matches_found != null ? " · " + d.matches_found + " match(es) found" : "";
    toast((d.message || "Rescanned") + countMsg, "success");
    loadMatches(); loadSevSummary(); loadAsset();
  } else {
    await window.apiErrorToast(res, "Rescan failed");
  }
}

async function loadEditTaxonomies() {
  const f = document.getElementById("edit-asset-form");
  if (!f) return;
  const taxRes = await api("/api/assets/taxonomies");
  if (!taxRes.ok) return;
  const taxData = await taxRes.json();
  const fill = (sel, items) => {
    if (!sel || !Array.isArray(items) || !items.length) return;
    const cur = sel.value;
    sel.innerHTML = "<option value=''>—</option>";
    items.forEach(i => {
      const o = document.createElement("option");
      o.value = i.code; o.textContent = i.label;
      sel.appendChild(o);
    });
    if (cur) sel.value = cur;
  };
  fill(f.asset_type_code, taxData.asset_type);
  fill(f.criticality_code, taxData.criticality);
}

async function openEdit() {
  const res = await api("/api/assets/" + ASSET_ID);
  if (!res.ok) { await window.apiErrorToast(res, "Failed to load asset"); return; }
  populateEditForm(await res.json());
  bootstrap.Modal.getOrCreateInstance(document.getElementById("edit-asset-modal")).show();
}

document.addEventListener("DOMContentLoaded", () => {
  loadEditTaxonomies(); loadAsset(); loadHistory(); loadMatches(); loadSevSummary();

  document.getElementById("match-status-filter").addEventListener("change", () => {
    _matchPage = 1; loadMatches();
  });

  let _matchQTimer;
  document.getElementById("match-q").addEventListener("input", () => {
    clearTimeout(_matchQTimer);
    _matchQTimer = setTimeout(() => { _matchPage = 1; loadMatches(); }, 300);
  });

  wireCpeTypeahead({
    searchInput: document.getElementById("edit-cpe-search"),
    resultsEl:   document.getElementById("edit-cpe-results"),
    onPick: async ({ vendor, product, cpe_prefix }) => {
      const f = document.getElementById("edit-asset-form");
      f.vendor.value = vendor;
      f.product.value = product;
      const v = f.version_friendly.value.trim();
      if (v) {
        const p = new URLSearchParams({ vendor, product, version: v });
        const r = await api("/api/assets/preview/version-resolution?" + p);
        const resolved = r.ok ? (await r.json()).nvd : v;
        f.cpe_string.value = cpe_prefix + ":" + (resolved || v) + ":*:*:*:*:*:*:*";
      } else {
        f.cpe_string.value = cpe_prefix;
      }
    },
  });

  const editForm = document.getElementById("edit-asset-form");
  if (editForm && editForm.version_friendly) {
    let _editVerTimer;
    editForm.version_friendly.addEventListener("input", () => {
      const cpe = editForm.cpe_string.value.trim();
      if (!cpe.startsWith("cpe:2.3:")) return;
      const parts = cpe.split(":");
      if (parts.length < 5) return;
      const prefix = parts.slice(0, 5).join(":");
      const v = editForm.version_friendly.value.trim();
      if (!v) {
        editForm.cpe_string.value = prefix;
        return;
      }
      clearTimeout(_editVerTimer);
      _editVerTimer = setTimeout(async () => {
        const vendor = editForm.vendor.value.trim();
        const product = editForm.product.value.trim();
        let resolved = v;
        if (vendor && product) {
          const p = new URLSearchParams({ vendor, product, version: v });
          const r = await api("/api/assets/preview/version-resolution?" + p);
          if (r.ok) resolved = (await r.json()).nvd || v;
        }
        const curParts = editForm.cpe_string.value.trim().split(":");
        if (curParts.length >= 5) {
          while (curParts.length < 13) curParts.push("*");
          curParts[5] = resolved;
          editForm.cpe_string.value = curParts.slice(0, 13).join(":");
        }
      }, 200);
    });
  }

  // Component CPE typeahead
  let _compCpePrefix = null;

  function updateCompPreview() {
    const ver = document.getElementById("comp-version").value.trim();
    const preview = document.getElementById("comp-cpe-preview");
    const previewText = document.getElementById("comp-cpe-preview-text");
    if (_compCpePrefix && ver) {
      previewText.textContent = _compCpePrefix + ":" + ver + ":*:*:*:*:*:*:*";
      preview.style.display = "";
    } else {
      preview.style.display = "none";
    }
  }

  wireCpeTypeahead({
    searchInput: document.getElementById("comp-cpe-search"),
    resultsEl:   document.getElementById("comp-cpe-results"),
    onPick: ({ vendor, product, cpe_prefix }) => {
      _compCpePrefix = cpe_prefix;
      document.getElementById("comp-cpe-search").value = product.replace(/_/g, " ");
      const labelEl = document.getElementById("comp-label");
      if (labelEl && !labelEl.value) labelEl.value = product.replace(/_/g, " ");
      document.getElementById("comp-version").focus();
      updateCompPreview();
    },
  });

  document.getElementById("comp-version").addEventListener("input", updateCompPreview);

  document.getElementById("comp-advanced-toggle").addEventListener("click", () => {
    const row = document.getElementById("comp-advanced-row");
    const btn = document.getElementById("comp-advanced-toggle");
    const hidden = row.classList.toggle("d-none");
    btn.textContent = hidden ? "▾ Advanced options" : "▴ Advanced options";
  });

  document.getElementById("add-component-btn").addEventListener("click", () => {
    document.getElementById("add-component-form").classList.remove("d-none");
    document.getElementById("comp-cpe-search").focus();
  });

  function resetCompForm() {
    document.getElementById("add-component-form").classList.add("d-none");
    document.getElementById("comp-cpe-search").value = "";
    document.getElementById("comp-version").value = "";
    document.getElementById("comp-label").value = "";
    document.getElementById("comp-version-type").value = "semantic";
    document.getElementById("comp-advanced-row").classList.add("d-none");
    document.getElementById("comp-advanced-toggle").textContent = "▾ Advanced options";
    document.getElementById("comp-cpe-preview").style.display = "none";
    _compCpePrefix = null;
  }

  document.getElementById("comp-cancel-btn").addEventListener("click", resetCompForm);

  document.getElementById("comp-save-btn").addEventListener("click", async () => {
    const version = document.getElementById("comp-version").value.trim();
    const label = document.getElementById("comp-label").value.trim();
    const vtype = document.getElementById("comp-version-type").value;
    if (!_compCpePrefix) {
      toast("Search and select a software from the dropdown first", "warning"); return;
    }
    if (!version) {
      toast("Enter the version number", "warning"); return;
    }
    const cpe = _compCpePrefix + ":" + version + ":*:*:*:*:*:*:*";
    const displayLabel = label || document.getElementById("comp-cpe-search").value.trim() + " " + version;
    const existing = (_currentAsset && _currentAsset.secondary_cpes) ? [..._currentAsset.secondary_cpes] : [];
    existing.push({ cpe_string: cpe, version_type: vtype, label: displayLabel });
    await saveSecondaryComponents(existing);
    resetCompForm();
  });

  document.getElementById("edit-btn").addEventListener("click", openEdit);
  document.getElementById("rescan-btn").addEventListener("click", rescan);
  document.getElementById("decommission-btn").addEventListener("click", decommission);
  const reactivateBtnEl = document.getElementById("reactivate-btn");
  if (reactivateBtnEl) {
    reactivateBtnEl.addEventListener("click", async () => {
      reactivateBtnEl.disabled = true;
      const res = await api("/api/assets/" + ASSET_ID, {
        method: "PUT",
        body: JSON.stringify({ status: "active" }),
      });
      reactivateBtnEl.disabled = false;
      if (res.ok) {
        toast("Asset reactivated", "success");
        loadAsset(); loadHistory(); loadMatches(); loadSevSummary();
      } else {
        const d = await res.json().catch(() => ({}));
        toast(d.detail || "Failed to reactivate asset", "danger");
      }
    });
  }
  document.getElementById("decomm-confirm-btn").addEventListener("click", async () => {
    bootstrap.Modal.getInstance(document.getElementById("decomm-confirm-modal")).hide();
    const res = await api("/api/assets/" + ASSET_ID, { method: "DELETE" });
    if (res.ok) { toast("Decommissioned", "success"); location.href = "/assets"; }
    else { const d = await res.json().catch(() => ({})); toast(d.detail || "Failed", "danger"); }
  });
  document.getElementById("save-match-btn").addEventListener("click", saveMatch);
  document.getElementById("save-edit-btn").addEventListener("click", saveEdit);
  const editAssetFormEl = document.getElementById("edit-asset-form");
  if (editAssetFormEl) {
    editAssetFormEl.addEventListener("submit", (e) => { e.preventDefault(); saveEdit(); });
  }
  const matchFormEl = document.getElementById("match-form");
  if (matchFormEl) {
    matchFormEl.addEventListener("submit", (e) => { e.preventDefault(); saveMatch(); });
  }

  window._onScanComplete = function () { loadMatches(); loadSevSummary(); };
});
