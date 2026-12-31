// Common helpers shared by every page.
//
// CSRF: the cve_csrf cookie is set on login (HttpOnly=false so JS can read).
// We mirror it into the X-CSRF-Token header on every state-changing request.

(function () {
  function getCookie(name) {
    const m = document.cookie.match(new RegExp("(^|;\\s*)" + name + "=([^;]*)"));
    return m ? decodeURIComponent(m[2]) : null;
  }

  // window.api wraps fetch with: JSON content-type, credentials, CSRF header,
  // and 401 → /login redirect.
  window.api = async function (url, options) {
    options = options || {};
    options.credentials = "include";
    options.headers = Object.assign({}, options.headers || {});
    // Don't set Content-Type for FormData — browser sets multipart boundary
    if (!(options.body instanceof FormData)) {
      options.headers["Content-Type"] = options.headers["Content-Type"] || "application/json";
    }
    const method = (options.method || "GET").toUpperCase();
    if (!["GET", "HEAD", "OPTIONS"].includes(method)) {
      const csrf = getCookie("cve_csrf");
      if (csrf) options.headers["X-CSRF-Token"] = csrf;
    }
    const res = await fetch(url, options);
    if (res.status === 401) {
      if (!window._authRedirecting) {
        window._authRedirecting = true;
        const next = encodeURIComponent(location.pathname + location.search);
        location.href = "/login?next=" + next;
      }
      return new Response(null, { status: 401 });
    }
    return res;
  };

  function _getToastStack() {
    let stack = document.getElementById("toast-stack");
    if (!stack) {
      stack = document.createElement("div");
      stack.id = "toast-stack";
      stack.style.cssText =
        "position:fixed;top:1rem;right:1rem;z-index:1095;display:flex;" +
        "flex-direction:column;gap:0.5rem;pointer-events:none;" +
        "max-width:min(420px,calc(100vw - 2rem))";
      document.body.appendChild(stack);
    }
    return stack;
  }

  window.toast = function (message, variant, duration, isHtml) {
    variant = variant || "info";
    duration = duration || 4500;
    const wrap = document.createElement("div");
    wrap.style.pointerEvents = "auto";
    wrap.innerHTML =
      '<div class="toast align-items-center text-bg-' + variant + ' border-0 show" role="alert">' +
      '  <div class="d-flex align-items-center">' +
      '    <div class="toast-body flex-fill"></div>' +
      '    <button type="button" class="btn-close btn-close-white me-2 m-auto" aria-label="Close"></button>' +
      "  </div>" +
      "</div>";
    const body = wrap.querySelector(".toast-body");
    if (isHtml) body.innerHTML = message;
    else body.textContent = message;
    const closeBtn = wrap.querySelector(".btn-close");
    if (closeBtn) closeBtn.addEventListener("click", () => wrap.remove());
    _getToastStack().appendChild(wrap);
    setTimeout(() => wrap.remove(), duration);
  };

  window.formatApiError = function (data, defaultMsg) {
    const fallback = defaultMsg || "Request failed";
    if (!data || data.detail == null) return fallback;
    const d = data.detail;
    if (typeof d === "string") return d;
    if (Array.isArray(d)) {
      return d.map(item => {
        if (typeof item === "string") return item;
        if (item && typeof item === "object") {
          const loc = Array.isArray(item.loc) ? item.loc.filter(x => x !== "body").join(".") : "";
          return (loc ? loc + ": " : "") + (item.msg || JSON.stringify(item));
        }
        return String(item);
      }).join("; ") || fallback;
    }
    if (typeof d === "object" && d.msg) return String(d.msg);
    return JSON.stringify(d);
  };

  window.apiErrorToast = async function (res, defaultMsg) {
    let msg = defaultMsg;
    try {
      const text = await res.text();
      if (text) {
        const data = JSON.parse(text);
        msg = window.formatApiError(data, defaultMsg);
      }
    } catch (e) {}
    window.toast(msg, "danger");
  };

  // Toast variant with an inline action button (used for "Undo" affordances).
  // action: { label, onClick, variant? } — onClick auto-dismisses the toast.
  window.actionToast = function (message, action, opts) {
    opts = opts || {};
    const variant = opts.variant || "info";
    const duration = opts.duration || 7000;
    const wrap = document.createElement("div");
    wrap.style.pointerEvents = "auto";
    const toastEl = document.createElement("div");
    toastEl.className = "toast align-items-center text-bg-" + variant + " border-0 show";
    toastEl.setAttribute("role", "alert");
    const flex = document.createElement("div");
    flex.className = "d-flex align-items-center";
    const body = document.createElement("div");
    body.className = "toast-body flex-fill";
    body.textContent = message;
    flex.appendChild(body);
    if (action && action.label) {
      const actionBtn = document.createElement("button");
      actionBtn.type = "button";
      actionBtn.className = "btn btn-sm btn-" + (action.variant || "light") + " me-2";
      actionBtn.textContent = action.label;
      actionBtn.addEventListener("click", () => {
        try { action.onClick && action.onClick(); } finally { wrap.remove(); }
      });
      flex.appendChild(actionBtn);
    }
    const close = document.createElement("button");
    close.type = "button";
    close.className = "btn-close btn-close-white me-2 m-auto";
    close.setAttribute("aria-label", "Close");
    close.addEventListener("click", () => wrap.remove());
    flex.appendChild(close);
    toastEl.appendChild(flex);
    wrap.appendChild(toastEl);
    _getToastStack().appendChild(wrap);
    setTimeout(() => wrap.remove(), duration);
  };

  window.parseUtc = function (iso) {
    if (!iso) return null;
    // Already has a timezone (Z or +hh:mm or -hh:mm)
    if (iso.endsWith('Z') || /[+-]\d{2}:\d{2}$/.test(iso)) return new Date(iso);
    return new Date(iso + 'Z');
  };

  window.formatDate = function (iso) {
    if (!iso) return "—";
    const d = window.parseUtc(iso);
    return d && !isNaN(d) ? d.toLocaleString() : String(iso);
  };

  window.formatIsoDate = function (iso) {
    if (!iso) return "";
    const d = window.parseUtc(iso);
    return d && !isNaN(d) ? d.toISOString().slice(0, 10) : String(iso);
  };

  window.formatRelativeTime = function (iso) {
    if (!iso) return "—";
    const d = window.parseUtc(iso);
    if (!d || isNaN(d)) return String(iso);
    const s = Math.floor((Date.now() - d.getTime()) / 1000);
    if (s < 60) return "just now";
    if (s < 3600) return Math.floor(s / 60) + "m ago";
    if (s < 86400) return Math.floor(s / 3600) + "h ago";
    if (s < 86400 * 30) return Math.floor(s / 86400) + "d ago";
    return d.toLocaleDateString();
  };

  window.severityBadge = function (sev) {
    const s = String(sev || "UNKNOWN");
    const cls = s.replace(/[^A-Za-z0-9_-]/g, "");
    return '<span class="badge severity-' + cls + '">' + escapeHtml(s) + "</span>";
  };

  window.severityScoreBadgeNode = function (sev, score) {
    const span = document.createElement("span");
    const s = String(sev || "UNKNOWN").toUpperCase().replace(/[^A-Za-z0-9_-]/g, "");
    span.className = "badge severity-" + s;
    const name = s.charAt(0) + s.slice(1).toLowerCase();
    span.textContent = score != null ? name + " " + score : name;
    return span;
  };

  // Auto-attach show/hide toggles to every `<div class="pw-toggle-wrap">`
  // containing an <input type="password">. Wrap markup is template-side;
  // the toggle button + handler are wired here so login / change-password /
  // any future password field all get the same affordance.
  // SVG namespace is required for the browser to actually render these as
  // SVG (not as generic XML / HTML elements with no paint). Without xmlns,
  // DOMParser puts the element in the HTML namespace and the icon shows
  // up as an empty 0×0 box.
  const _SVG_NS = "http://www.w3.org/2000/svg";
  const _EYE_PATHS = [
    "M16 8s-3-5.5-8-5.5S0 8 0 8s3 5.5 8 5.5S16 8 16 8M1.173 8a13 13 0 0 1 1.66-2.043C4.12 4.668 5.88 3.5 8 3.5s3.879 1.168 5.168 2.457A13 13 0 0 1 14.828 8q-.086.13-.195.288c-.335.48-.83 1.12-1.465 1.755C11.879 11.332 10.119 12.5 8 12.5s-3.879-1.168-5.168-2.457A13 13 0 0 1 1.172 8z",
    "M8 5.5a2.5 2.5 0 1 0 0 5 2.5 2.5 0 0 0 0-5M4.5 8a3.5 3.5 0 1 1 7 0 3.5 3.5 0 0 1-7 0",
  ];
  const _EYE_OFF_PATHS = [
    "M13.359 11.238C15.06 9.72 16 8 16 8s-3-5.5-8-5.5a7 7 0 0 0-2.79.588l.77.771A6 6 0 0 1 8 3.5c2.12 0 3.879 1.168 5.168 2.457A13 13 0 0 1 14.828 8q-.086.13-.195.288c-.335.48-.83 1.12-1.465 1.755q-.247.248-.517.486zm-1.514 1.515l8 8a.5.5 0 0 1-.707.707L11.55 13.61a7 7 0 0 1-3.55.892C3 14.5 0 8 0 8s.7-1.27 1.871-2.57L.293 3.85a.5.5 0 1 1 .707-.708l11 11zM2.578 6.13l1.293 1.292A4 4 0 0 0 9.4 12.95l1.146 1.146a6 6 0 0 1-2.547.404C5.88 14.5 4.12 13.332 2.832 12.043A13 13 0 0 1 1.172 10s.665-1.114 1.406-2.084q.193-.252.4-.492z",
    "M6.07 8.94 9.06 11.93a3 3 0 0 1-2.99-2.99zM7.06 5.05a3 3 0 0 1 2.5.79l.7.7-.7.7a3 3 0 0 1-4.2 0l-.7-.7A4 4 0 0 1 7.06 5.05",
  ];
  function _eyeIconNode(off) {
    const svg = document.createElementNS(_SVG_NS, "svg");
    svg.setAttribute("viewBox", "0 0 16 16");
    svg.setAttribute("fill", "currentColor");
    svg.setAttribute("aria-hidden", "true");
    (off ? _EYE_OFF_PATHS : _EYE_PATHS).forEach(d => {
      const p = document.createElementNS(_SVG_NS, "path");
      p.setAttribute("d", d);
      svg.appendChild(p);
    });
    return svg;
  }
  function _initPwToggle(wrap) {
    const input = wrap.querySelector('input[type="password"], input[type="text"]');
    if (!input || wrap.dataset.pwToggleWired) return;
    wrap.dataset.pwToggleWired = "1";
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "pw-toggle-btn";
    btn.setAttribute("aria-label", "Show password");
    btn.setAttribute("aria-pressed", "false");
    const setIcon = (shown) => {
      btn.replaceChildren(_eyeIconNode(shown));
    };
    setIcon(false);
    btn.addEventListener("click", () => {
      const shown = input.type === "password";
      input.type = shown ? "text" : "password";
      btn.setAttribute("aria-label", shown ? "Hide password" : "Show password");
      btn.setAttribute("aria-pressed", shown ? "true" : "false");
      setIcon(shown);
    });
    wrap.appendChild(btn);
  }
  document.addEventListener("DOMContentLoaded", () => {
    document.querySelectorAll(".pw-toggle-wrap").forEach(_initPwToggle);
  });

  // Standardised empty-state renderer used across list pages. Builds the
  // existing .table-empty-state markup with safe DOM methods so callers
  // can pass user-controlled strings (titles, subs) without XSS surface.
  //
  // opts: { icon, title, sub, cta }
  //   icon  — one of "search" / "inbox" / "shield" / "plus", or raw SVG string
  //   title — required heading text
  //   sub   — optional one-line subhead
  //   cta   — optional { label, href, onClick, variant }
  //           variant ∈ { "primary" (default) | "secondary" | "outline-secondary" }
  //
  // ``container`` may be a DOM element, a selector, or a <tbody> — in the
  // tbody case the helper auto-wraps the empty-state in a colspan'd row.
  // Empty-state icons as path-data arrays. Built with createElementNS so
  // they land in the SVG namespace and render correctly — DOMParser-ing
  // unnamespaced markup strings doesn't, the SVG appears as a 0×0 box.
  const _EMPTY_ICON_PATHS = {
    search: [
      "M11.742 10.344a6.5 6.5 0 1 0-1.397 1.398h-.001c.03.04.062.078.098.115l3.85 3.85a1 1 0 0 0 1.415-1.414l-3.85-3.85a1.007 1.007 0 0 0-.115-.099zm-5.242 1.656a5.5 5.5 0 1 1 0-11 5.5 5.5 0 0 1 0 11z",
    ],
    inbox: [
      "M4.98 4a.5.5 0 0 0-.39.188L1.54 8H6a.5.5 0 0 1 .5.5 1.5 1.5 0 1 0 3 0A.5.5 0 0 1 10 8h4.46l-3.05-3.812A.5.5 0 0 0 11.02 4zm9.954 5H10.45a2.5 2.5 0 0 1-4.9 0H1.066l.32 2.562a.5.5 0 0 0 .497.438h12.234a.5.5 0 0 0 .496-.438zM3.809 3.563A1.5 1.5 0 0 1 4.981 3h6.038a1.5 1.5 0 0 1 1.172.563l3.7 4.625a.5.5 0 0 1 .105.374l-.39 3.124A1.5 1.5 0 0 1 14.117 13H1.883a1.5 1.5 0 0 1-1.489-1.314l-.39-3.124a.5.5 0 0 1 .106-.374z",
    ],
    shield: [
      "M5.338 1.59a61 61 0 0 0-2.837.856.48.48 0 0 0-.328.39c-.554 4.157.726 7.19 2.253 9.188a10.7 10.7 0 0 0 2.287 2.233c.346.244.652.42.893.533q.18.085.293.118a1 1 0 0 0 .101.025 1 1 0 0 0 .1-.025q.114-.034.294-.118c.24-.113.547-.29.893-.533a10.7 10.7 0 0 0 2.287-2.233c1.527-1.997 2.807-5.031 2.253-9.188a.48.48 0 0 0-.328-.39c-.651-.213-1.75-.56-2.837-.856C9.552 1.29 8.531 1.067 8 1.067c-.53 0-1.552.223-2.662.524zM5.072.56C6.157.265 7.31 0 8 0s1.843.265 2.928.56c1.11.3 2.229.655 2.887.87a1.54 1.54 0 0 1 1.044 1.262c.596 4.477-.787 7.795-2.465 9.99a11.8 11.8 0 0 1-2.517 2.453 7 7 0 0 1-1.048.625c-.28.132-.581.24-.829.24s-.548-.108-.829-.24a7 7 0 0 1-1.048-.625 11.8 11.8 0 0 1-2.517-2.453C1.928 10.487.545 7.169 1.141 2.692A1.54 1.54 0 0 1 2.185 1.43 63 63 0 0 1 5.072.56",
    ],
    plus: [
      "M8 4a.5.5 0 0 1 .5.5v3h3a.5.5 0 0 1 0 1h-3v3a.5.5 0 0 1-1 0v-3h-3a.5.5 0 0 1 0-1h3v-3A.5.5 0 0 1 8 4z",
      "M8 15A7 7 0 1 1 8 1a7 7 0 0 1 0 14m0 1A8 8 0 1 0 8 0a8 8 0 0 0 0 16",
    ],
  };

  function _buildEmptyIconNode(key) {
    const paths = _EMPTY_ICON_PATHS[key];
    if (!paths) return null;
    const svg = document.createElementNS(_SVG_NS, "svg");
    svg.setAttribute("viewBox", "0 0 16 16");
    svg.setAttribute("width", "40");
    svg.setAttribute("height", "40");
    svg.setAttribute("fill", "currentColor");
    paths.forEach(d => {
      const p = document.createElementNS(_SVG_NS, "path");
      p.setAttribute("d", d);
      svg.appendChild(p);
    });
    return svg;
  }

  function _emptyStateNode(opts) {
    const wrap = document.createElement("div");
    wrap.className = "table-empty-state";
    if (opts.icon) {
      const iconWrap = document.createElement("span");
      iconWrap.className = "empty-icon";
      const svgNode = _buildEmptyIconNode(opts.icon);
      if (svgNode) iconWrap.appendChild(svgNode);
      wrap.appendChild(iconWrap);
    }
    if (opts.title) {
      const title = document.createElement("div");
      title.className = "empty-title";
      title.textContent = opts.title;
      wrap.appendChild(title);
    }
    if (opts.sub) {
      const sub = document.createElement("div");
      sub.className = "empty-sub";
      sub.textContent = opts.sub;
      wrap.appendChild(sub);
    }
    // Single cta or an array of ctas. The first cta defaults to primary,
    // the rest to outline-secondary unless explicitly overridden.
    const ctas = opts.ctas || (opts.cta ? [opts.cta] : []);
    if (ctas.length) {
      const ctaWrap = document.createElement("div");
      ctaWrap.className = "d-flex gap-2 justify-content-center align-items-center flex-wrap";
      ctas.forEach((cta, i) => {
        if (!cta || !cta.label) return;
        const isLink = !!cta.href;
        const ctl = document.createElement(isLink ? "a" : "button");
        const variant = cta.variant || (i === 0 ? "primary" : "outline-secondary");
        ctl.className = "btn btn-sm btn-" + variant;
        ctl.textContent = cta.label;
        if (isLink) {
          ctl.href = cta.href;
        } else {
          ctl.type = "button";
        }
        if (cta.dataset) {
          for (const [k, v] of Object.entries(cta.dataset)) ctl.dataset[k] = v;
        }
        if (cta.onClick) ctl.addEventListener("click", cta.onClick);
        ctaWrap.appendChild(ctl);
      });
      wrap.appendChild(ctaWrap);
    }
    return wrap;
  }

  window.renderEmptyState = function (container, opts) {
    const target = typeof container === "string"
      ? document.querySelector(container)
      : container;
    if (!target) return;
    target.replaceChildren();
    if (target.tagName === "TBODY") {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      if (opts.colspan) td.colSpan = opts.colspan;
      td.appendChild(_emptyStateNode(opts));
      tr.appendChild(td);
      target.appendChild(tr);
    } else {
      target.appendChild(_emptyStateNode(opts));
    }
  };

  // Per-user watchlist localStorage cache, shared between the Intel feed
  // (news.js) and the GitHub Advisories feed (github.js). Both consumers
  // want the same key shape but different value shapes, so the helpers stay
  // shape-agnostic — pass the array/object you want stored, get it back.
  window.watchlistCacheKey = function () {
    return "u" + (window._uid || "0") + "_intel_watchlist_cache";
  };
  window.watchlistCacheGet = function () {
    try { return JSON.parse(localStorage.getItem(window.watchlistCacheKey()) || "null"); }
    catch (_) { return null; }
  };
  window.watchlistCacheSet = function (value) {
    try { localStorage.setItem(window.watchlistCacheKey(), JSON.stringify(value)); }
    catch (_) {}
  };

  // Bootstrap-style pagination ul builder. The five list pages all want the
  // same «/Prev/N N N/Next/» layout against `{ page, total, page_size }`
  // payloads — vary only the click handler and a couple of cosmetic flags.
  //
  // opts:
  //   onPage(p)       — callback invoked with the new page number
  //   firstLast       — show «/» (default true)
  //   prevNext        — show Prev/Next (default true)
  //   hideIfSingle    — empty the container when totalPages<=1 (default true)
  //   windowSize      — how many neighbours on each side of current (default 2)
  //   scrollTop       — scroll to top on click (default false)
  //   tag             — "a" or "button" (default "a")
  window.renderPagination = function (container, data, opts) {
    opts = opts || {};
    const el = (typeof container === "string")
      ? document.getElementById(container) || document.querySelector(container)
      : container;
    if (!el) return;
    el.replaceChildren();
    const totalPages = Math.max(1, Math.ceil((data.total || 0) / (data.page_size || 1)));
    const hideIfSingle = opts.hideIfSingle !== false;
    if (totalPages <= 1 && hideIfSingle) return;
    const tag = opts.tag === "button" ? "button" : "a";
    const winSize = opts.windowSize == null ? 2 : opts.windowSize;
    const onPage = opts.onPage || function () {};

    function add(label, pageNum, disabled, active) {
      const li = document.createElement("li");
      li.className = "page-item" + (disabled ? " disabled" : "") + (active ? " active" : "");
      const ctl = document.createElement(tag);
      ctl.className = "page-link";
      ctl.textContent = label;
      if (tag === "a") {
        ctl.href = "#";
        ctl.addEventListener("click", (e) => {
          e.preventDefault();
          if (disabled || active) return;
          onPage(pageNum);
          if (opts.scrollTop) window.scrollTo(0, 0);
        });
      } else {
        ctl.type = "button";
        if (!disabled && !active) {
          ctl.addEventListener("click", () => {
            onPage(pageNum);
            if (opts.scrollTop) window.scrollTo(0, 0);
          });
        }
      }
      li.appendChild(ctl);
      el.appendChild(li);
    }

    if (opts.firstLast !== false) add("«", 1, data.page === 1);
    if (opts.prevNext !== false) add("Prev", Math.max(1, data.page - 1), data.page === 1);
    for (let p = Math.max(1, data.page - winSize); p <= Math.min(totalPages, data.page + winSize); p++) {
      add(String(p), p, false, p === data.page);
    }
    if (opts.prevNext !== false) add("Next", Math.min(totalPages, data.page + 1), data.page === totalPages);
    if (opts.firstLast !== false) add("»", totalPages, data.page === totalPages);
  };

  // Walk an NVD-style ``configurations`` tree and flatten the vulnerable CPE
  // matches into { vendor, product, ranges[] } entries. Returns an array
  // suitable for an "Affected versions" list. The caller decides how many to
  // render (CVE detail uses 20, match modal uses 10) and how to format the
  // vendor/product separator.
  window.parseAffectedVersions = function (configurations) {
    if (!Array.isArray(configurations) || !configurations.length) return [];
    const products = {};
    function walk(nodes) {
      if (!Array.isArray(nodes)) return;
      nodes.forEach(node => {
        (node.cpeMatch || []).forEach(m => {
          if (!m.vulnerable) return;
          // cpe:2.3:type:vendor:product:version:...
          const parts   = (m.criteria || "").split(":");
          const vendor  = parts[3] || "?";
          const product = parts[4] || "?";
          const version = parts[5] || "*";
          const key = vendor + ":" + product;
          if (!products[key]) products[key] = { vendor, product, ranges: [] };
          let range;
          if (version !== "*" && version !== "-") {
            range = "= " + version;
          } else {
            const si = m.versionStartIncluding, se = m.versionStartExcluding;
            const ei = m.versionEndIncluding,   ee = m.versionEndExcluding;
            const lo = si ? ("≥ " + si) : se ? ("> " + se) : "";
            const hi = ee ? ("< " + ee) : ei ? ("≤ " + ei) : "";
            range = [lo, hi].filter(Boolean).join(" and ") || "all versions";
          }
          products[key].ranges.push(range);
        });
        walk(node.children);
      });
    }
    configurations.forEach(cfg => walk(cfg.nodes || []));
    return Object.values(products);
  };

  // Vertical "NEW" / "UPD" strip rendered on the left edge of a CVE card.
  // Returns "" when the kind doesn't qualify so callers can concat directly.
  window.newStripHtml = function (kind) {
    if (kind === "new") {
      return '<div style="position:absolute;left:0;top:0;bottom:0;width:18px;background:var(--new-color);display:flex;align-items:center;justify-content:center">'
        + '<span style="writing-mode:vertical-rl;transform:rotate(180deg);font-size:0.48rem;font-weight:900;color:#000;letter-spacing:0.15em">NEW</span>'
        + '</div>';
    }
    if (kind === "changed") {
      return '<div style="position:absolute;left:0;top:0;bottom:0;width:18px;background:var(--changed-color);display:flex;align-items:center;justify-content:center">'
        + '<span style="writing-mode:vertical-rl;transform:rotate(180deg);font-size:0.48rem;font-weight:900;color:#fff;letter-spacing:0.15em">UPD</span>'
        + '</div>';
    }
    return "";
  };

  // EPSS thresholds: ≥0.5 critical, ≥0.1 high, else muted.
  // Use epssColor for raw colour-pick; epssBadgeHtml when you want a full
  // labelled span. Keep thresholds in sync by editing here, not inline.
  window.epssColor = function (score) {
    if (score == null) return "var(--text-muted)";
    return score >= 0.5 ? "var(--sev-critical)"
         : score >= 0.1 ? "var(--sev-high)"
         : "var(--text-muted)";
  };
  window.epssBadgeHtml = function (score, opts) {
    if (score == null) return "";
    opts = opts || {};
    const colour = window.epssColor(score);
    const pct = (score * 100).toFixed(2);
    const prefix = opts.bare ? "" : "EPSS ";
    return '<span style="color:' + colour + ';font-size:var(--text-xs);font-weight:600" '
      + 'title="EPSS: probability of exploitation in 30 days">' + prefix + pct + '%</span>';
  };

  window.cvssAccessLabel = function (vector) {
    if (!vector || typeof vector !== "string") return null;
    const av = (vector.match(/AV:([NALP])/i) || [])[1];
    const pr = (vector.match(/PR:([NLH])/i) || [])[1];
    if (!av || !pr) return null;
    const avKey = av.toUpperCase();
    const prKey = pr.toUpperCase();
    const avMap = { N: "remote", A: "adjacent", L: "local", P: "physical" };
    const prMap = { N: "anon", L: "user", H: "sudo" };
    return (avMap[avKey] || avKey) + "." + (prMap[prKey] || prKey);
  };

  window.cvssAccessTier = function (label) {
    if (!label) return 0;
    if (label === "remote.anon") return 1;
    if (label === "remote.user" || label === "adjacent.anon") return 2;
    if (
      label === "remote.sudo" ||
      label === "adjacent.user" ||
      label === "local.anon" ||
      label === "local.user"
    ) return 3;
    return 4;
  };

  window.cvssAccessBadgeNode = function (vector) {
    const label = window.cvssAccessLabel(vector);
    if (!label) return null;
    const tier = window.cvssAccessTier(label);
    const span = document.createElement("span");
    span.className = "access-pill tier-" + tier;
    span.textContent = label;
    return span;
  };

  window.cvssAccessBadgeHtml = function (vector) {
    const label = window.cvssAccessLabel(vector);
    if (!label) return "";
    const tier = window.cvssAccessTier(label);
    return '<span class="access-pill tier-' + tier + '">' + escapeHtml(label) + "</span>";
  };

  // IST clock — synced to server time on page load, then ticks locally.
  (function () {
    const el = document.getElementById("ist-clock");
    if (!el) return;
    let _offset = 0; // ms difference: server - client

    function tick() {
      if (document.hidden) return;
      const now = new Date(Date.now() + _offset);
      el.textContent = now.toLocaleString("en-IN", {
        timeZone: "Asia/Kolkata",
        day: "2-digit", month: "short", year: "numeric",
        hour: "2-digit", minute: "2-digit", second: "2-digit",
        hour12: false,
      }) + " IST";
    }

    fetch("/api/server-time").then(r => r.json()).then(d => {
      _offset = window.parseUtc(d.iso).getTime() - Date.now();
    }).catch(() => {}).finally(() => {
      tick();
      setInterval(tick, 1000);
    });
  })();

  // Prefetch nav links on hover so clicks feel instant
  document.addEventListener("mouseover", function (e) {
    var a = e.target.closest("nav a[href]");
    if (!a) return;
    var href = a.getAttribute("href");
    if (!href || href === "#" || href.startsWith("http") || href.startsWith("mailto")) return;
    if (document.querySelector('link[rel="prefetch"][href="' + href + '"]')) return;
    var link = document.createElement("link");
    link.rel = "prefetch";
    link.href = href;
    document.head.appendChild(link);
  });

  document.addEventListener("click", async (e) => {
    if (e.target && e.target.id === "logout-link") {
      e.preventDefault();
      await window.api("/api/auth/logout", { method: "POST" }).catch(() => {});
      // Clear cookies client-side too in case the server call failed
      document.cookie = "cve_session=;path=/;max-age=0";
      document.cookie = "cve_csrf=;path=/;max-age=0";
      location.href = "/login";
    }
  });

  // ── Global Scan Now (navbar) ────────────────────────────────────────────────
  // Scan controls live in the navbar (base.html) so they're available on every
  // page. Pages that want a data-reload after scan completes set:
  //   window._onScanComplete = function() { ... };

  let _scanPollHandle = null;
  let _scanTriggerTime = 0; // epoch ms when Scan Now was clicked
  let _pollJobName = "manual_scan"; // which job the poll loop is tracking
  let _scanIsOwner = false; // true only when the current user triggered this scan

  function _scanEls() {
    return {
      btn:          document.getElementById("scan-now-btn"),
      spin:         document.getElementById("scan-now-spinner"),
      label:        document.getElementById("scan-now-label"),
      cancel:       document.getElementById("scan-cancel-btn"),
      statusText:   document.getElementById("scan-status-text"),
      stepBadge:    document.getElementById("scan-step-badge"),
      progressWrap: document.getElementById("scan-progress-wrap"),
      progressBar:  document.getElementById("scan-progress-bar"),
    };
  }

  // Split "Step 3/8: Refreshing EPSS scores..." into { badge: "3/8", text:
  // "Refreshing EPSS scores..." }. Caller decides how to render each piece.
  function _parseScanMsg(raw) {
    if (!raw) return { badge: "", text: "" };
    const m = raw.match(/^Step\s+(\d+)\s*\/\s*(\d+)\s*:\s*(.*)$/i);
    if (m) return { badge: m[1] + "/" + m[2], text: m[3].trim() };
    return { badge: "", text: raw };
  }

  function _updateProgressBar(e, msg) {
    if (!e.progressBar) return;
    const m = msg && msg.match(/Step\s+(\d+)\/(\d+)/i);
    const next = m ? Math.round((parseInt(m[1]) / parseInt(m[2])) * 100) + "%" : "15%";
    // Skip the write if the width is unchanged — setting the same inline
    // style still invalidates the toolbar layer (backdrop-filter then
    // re-rasterises and stutters the comet animation).
    if (e.progressBar.style.width !== next) e.progressBar.style.width = next;
  }

  // Pushes both the "N/M" badge and the human-readable step text into the
  // toolbar. ``prefix`` is an optional non-owner annotation
  // ("Scan in progress by alice — ").
  function _renderScanStatus(e, rawMsg, prefix) {
    const parsed = _parseScanMsg(rawMsg);
    if (typeof window._onScanProgress === "function") {
      const m = rawMsg && rawMsg.match(/Step\s+(\d+)\s*\/\s*(\d+)/i);
      const stepIdx = m ? Math.max(0, Math.min(7, parseInt(m[1], 10) - 1)) : null;
      window._onScanProgress({ running: true, stepIdx, rawMsg: parsed.text || rawMsg || "Scanning…" });
    }
    if (e.stepBadge) {
      if (parsed.badge) {
        if (e.stepBadge.textContent !== parsed.badge) e.stepBadge.textContent = parsed.badge;
        e.stepBadge.classList.remove("d-none");
      } else {
        e.stepBadge.classList.add("d-none");
      }
    }
    if (e.statusText) {
      e.statusText.classList.remove("d-none");
      const text = (prefix || "") + (parsed.text || "Scanning…");
      if (e.statusText.textContent !== text) {
        e.statusText.textContent = text;
        e.statusText.title = text;
      }
    }
  }

  function _scanSetRunning(msg, showCancel = true) {
    const e = _scanEls();
    if (!e.btn) return;
    e.btn.disabled = true;
    e.spin.classList.remove("d-none");
    e.label.textContent = "Scanning...";
    if (showCancel) e.cancel.classList.remove("d-none");
    else e.cancel.classList.add("d-none");
    if (e.progressWrap) {
      e.progressWrap.classList.remove("d-none");
      if (msg) _renderScanStatus(e, msg, "");
      _updateProgressBar(e, msg || "");
    }
    document.body.classList.add("scan-running");
  }

  function _scanSetIdle(labelText) {
    const e = _scanEls();
    if (!e.btn) return;
    e.btn.disabled = false;
    e.spin.classList.add("d-none");
    e.label.textContent = labelText || "Scan Now";
    e.cancel.classList.add("d-none");
    if (e.progressWrap) {
      e.progressWrap.classList.add("d-none");
      if (e.progressBar) e.progressBar.style.width = "0%";
    }
    document.body.classList.remove("scan-running");
    if (typeof window._onScanProgress === "function") {
      window._onScanProgress({ running: false, stepIdx: null, rawMsg: "" });
    }
  }

  function _startPoll() {
    if (_scanPollHandle) clearInterval(_scanPollHandle);
    let attempts = 0;
    _scanPollHandle = setInterval(async () => {
      if (document.hidden) return;
      attempts++;
      if (attempts > 600) { clearInterval(_scanPollHandle); _scanPollHandle = null; return; }
      const r = await window.api("/api/jobs/latest?job_name=" + _pollJobName);
      if (!r.ok) return;
      const j = await r.json();
      if (!j.exists) return;

      // If this result is from a previous completed run (before we triggered),
      // keep waiting — the new run hasn't started yet.
      if (j.status !== "running" && _scanTriggerTime) {
        const jobAge = _scanTriggerTime - window.parseUtc(j.started_at).getTime();
        if (jobAge > 10000) return;
      }

      const e = _scanEls();
      if (j.status === "running") {
        const rawMsg = j.progress_message || "Scanning...";
        const prefix = _scanIsOwner
          ? ""
          : "Scan in progress by " + (j.triggered_by || "another user") + " — ";
        if (e.progressWrap) {
          e.progressWrap.classList.remove("d-none");
          _renderScanStatus(e, rawMsg, prefix);
          _updateProgressBar(e, rawMsg);
        }
        return;
      }

      clearInterval(_scanPollHandle); _scanPollHandle = null;
      // "partial" means the pipeline completed but some sub-steps logged
      // warnings (see B31). Treat as success in the toolbar — the jobs page
      // shows the amber badge. "failed" means the scan itself errored.
      const ok = j.status === "success" || j.status === "partial";
      if (e.statusText) e.statusText.classList.add("d-none");
      if (e.stepBadge) e.stepBadge.classList.add("d-none");

      if (_scanIsOwner) {
        if (e.label) e.label.textContent = ok ? "Done" : "Failed";
        if (_pollJobName === "manual_scan") {
          if (ok) {
            const newV = j.new_vulnerabilities;
            const newI = j.new_intel;
            const newE = j.escalated_vulnerabilities || 0;
            const newK = j.new_kev_matches || 0;
            let msg = "Scan complete";
            const parts = [];
            if (newV > 0) parts.push(`<a href="/matches" style="color:inherit;text-decoration:underline">+${newV} new CVE match${newV !== 1 ? "es" : ""}</a>`);
            if (newI > 0) parts.push(`+${newI} new intel`);
            if (newE > 0) parts.push(`${newE} severity change${newE !== 1 ? "s" : ""}`);
            if (newK > 0) parts.push(`${newK} new KEV`);
            if (parts.length) msg = parts.join(" · ");
            else if (newV === 0 && newI === 0 && newE === 0 && newK === 0) msg = "Scan complete — no new findings";
            toast(msg, "success", 5000, parts.length > 0);
          } else {
            toast("Scan " + j.status, "danger");
          }
        }
      }
      // Observers just get a quiet data refresh, no toast
      setTimeout(() => {
        _scanSetIdle("Scan Now");
        if (typeof window._loadNotifications === "function") window._loadNotifications();
        if (typeof window._onScanComplete === "function") window._onScanComplete();
      }, _scanIsOwner ? 2000 : 0);
    }, 2000);
  }

  async function _startScanNow() {
    _pollJobName = "manual_scan";
    _scanIsOwner = true;
    _scanSetRunning("Queuing...");
    _scanTriggerTime = Date.now();
    const res = await window.api("/api/jobs/scan-now", {
      method: "POST",
      body: JSON.stringify({ skip_fetch: false }),
    });
    if (res.status === 409) {
      const data = await res.json();
      toast(data.detail || "A scan is already running", "warning");
      _scanSetIdle("Scan Now");
      return;
    }
    if (!res.ok) {
      await window.apiErrorToast(res, "Failed to queue scan");
      _scanSetIdle("Scan Now");
      return;
    }
    _startPoll();
  }

  async function _cancelScan() {
    if (!confirm("Cancel the running scan? In-flight requests will finish in the background.")) return;
    const r = await window.api("/api/jobs/cancel?job_name=manual_scan", { method: "POST" });
    if (!r.ok) { await window.apiErrorToast(r, "Cancel failed"); return; }
    const j = await r.json();
    toast(j.note || "Cancelled", "success");
    if (_scanPollHandle) { clearInterval(_scanPollHandle); _scanPollHandle = null; }
    _scanSetIdle("Scan Now");
  }

  async function _resumeIfRunning() {
    // Check manual_scan first (user-triggered); fall back to match_scan (scheduler).
    for (const jobName of ["manual_scan", "match_scan"]) {
      const r = await window.api("/api/jobs/latest?job_name=" + jobName);
      if (!r.ok) continue;
      const j = await r.json();
      if (!j.exists || j.status !== "running") continue;
      _pollJobName = jobName;
      _scanTriggerTime = 0;
      _scanIsOwner = j.triggered_by === window._username;
      const msg = _scanIsOwner
        ? (j.progress_message || "Scanning...")
        : "Scan in progress by " + (j.triggered_by || "another user");
      // Observers: show progress but no cancel button
      _scanSetRunning(msg, _scanIsOwner);
      _startPoll();
      return;
    }
  }

  // Pause the scan-arc animation when the tab is hidden. The CSS rule on
   // body.tab-hidden flips animation-play-state to paused, so the GPU
   // composes no frames while the user is on another tab.
   function _syncTabVisibility() {
     document.body.classList.toggle("tab-hidden", document.hidden);
   }
   document.addEventListener("visibilitychange", _syncTabVisibility);
   _syncTabVisibility();

  document.addEventListener("DOMContentLoaded", () => {
    const btnScan = document.getElementById("scan-now-btn");
    const btnCancel = document.getElementById("scan-cancel-btn");
    if (btnScan) {
      btnScan.addEventListener("click", _startScanNow);
      btnCancel && btnCancel.addEventListener("click", _cancelScan);
      _resumeIfRunning();
    }
    window.initTooltips(document);
  });
  // ────────────────────────────────────────────────────────────────────────────

  function escapeHtml(s) {
    return (s == null ? "" : String(s)).replace(/[&<>"']/g, c => ({
      "&":"&amp;","<":"&lt;",">":"&gt;","\"":"&quot;","'":"&#39;"
    }[c]));
  }
  window.escapeHtml = escapeHtml;

  // Tooltip helper — delegates to oat.css's pure-CSS [data-tooltip] instead of
  // Bootstrap JS Tooltip so table re-renders never leak orphaned .tooltip popups
  // and oat.min.js + Bootstrap don't race over [title] attributes.
  window.initTooltips = function(root) {
    (root || document).querySelectorAll("[title]").forEach(el => {
      // Leave long multi-line table cell hover text as native browser title
      if (el.tagName === "TD" || el.tagName === "SPAN" && (el.getAttribute("title") || "").length > 160) {
        return;
      }
      const txt = el.getAttribute("title");
      if (txt) {
        el.setAttribute("data-tooltip", txt);
        if (!el.hasAttribute("aria-label")) el.setAttribute("aria-label", txt);
        if (el.closest("#toolbar") && !el.hasAttribute("data-tooltip-placement")) {
          el.setAttribute("data-tooltip-placement", "bottom");
        }
      }
      el.removeAttribute("title");
    });
  };

  let _cveDetailSeq = 0;

  /**
   * Open a modal with full detail for a CVE.
   * Available on every page (modal is in base.html). Click any CVE ID to open.
   */
  window.openCveDetail = async function (cveId) {
    const titleEl = document.getElementById("cve-detail-title");
    const bodyEl = document.getElementById("cve-detail-body");
    const nvdLink = document.getElementById("cve-detail-nvd-link");
    if (!titleEl || !bodyEl) return;
    const mySeq = ++_cveDetailSeq;

    // Wire ignore button — only visible on watchlist page when watchlist mode is active
    const ignoreBtn = document.getElementById("cve-detail-ignore-btn");
    if (ignoreBtn) {
      ignoreBtn.onclick = null;
      if (typeof window.ignoreCve === "function" && window._wlActive) {
        const alreadyIgnored = window._ignored && window._ignored.has(cveId);
        ignoreBtn.textContent = alreadyIgnored ? "Ignored" : "Ignore";
        ignoreBtn.disabled = !!alreadyIgnored;
        ignoreBtn.classList.remove("d-none");
        ignoreBtn.onclick = async () => {
          await window.ignoreCve(cveId);
          ignoreBtn.textContent = "Ignored";
          ignoreBtn.disabled = true;
          bootstrap.Modal.getInstance(document.getElementById("cve-detail-modal")).hide();
        };
      } else {
        ignoreBtn.classList.add("d-none");
      }
    }

    titleEl.textContent = cveId;
    bodyEl.textContent = "";
    const _loadWrap = document.createElement("div");
    _loadWrap.className = "d-flex align-items-center gap-2 text-muted py-3";
    const _spin = document.createElement("span");
    _spin.className = "spinner-border spinner-border-sm";
    _loadWrap.appendChild(_spin);
    _loadWrap.appendChild(document.createTextNode(" Loading…"));
    bodyEl.appendChild(_loadWrap);
    nvdLink.href = "https://nvd.nist.gov/vuln/detail/" + encodeURIComponent(cveId);
    bootstrap.Modal.getOrCreateInstance(document.getElementById("cve-detail-modal")).show();

    const r = await window.api("/api/cves/" + encodeURIComponent(cveId));
    if (mySeq !== _cveDetailSeq) return;
    if (!r.ok) { bodyEl.innerHTML = "<em>Couldn't load CVE detail.</em>"; return; }
    const c = await r.json();
    if (mySeq !== _cveDetailSeq) return;

    const sev = c.severity || "UNKNOWN";

    // Parse configurations into readable affected version ranges
    let affectedHtml = "";
    const rows = window.parseAffectedVersions(c.configurations).slice(0, 20);
    if (rows.length) {
      affectedHtml = "<h6 class='mt-3'>Affected versions</h6><ul class='small mb-0'>"
        + rows.map(p =>
            "<li><strong>" + escapeHtml(p.vendor + " / " + p.product) + "</strong>: "
            + p.ranges.map(r => "<code>" + escapeHtml(r) + "</code>").join(", ") + "</li>"
          ).join("") + "</ul>";
    }

    function _refItem(r) {
      const url = String((r && (r.url || r)) || "").trim();
      const tags = (r && r.tags) || [];
      const nonPatchTags = tags.filter(t => t !== "Patch");
      const linkHtml = /^https?:\/\//i.test(url)
        ? '<a href="' + escapeHtml(url) + '" target="_blank" rel="noopener noreferrer">' + escapeHtml(url) + "</a>"
        : '<span>' + escapeHtml(url) + '</span>';
      return "<li>" + linkHtml
        + (nonPatchTags.length ? ' <span class="text-muted small">[' + nonPatchTags.map(escapeHtml).join(", ") + ']</span>' : "")
        + "</li>";
    }
    let patchHtml = "", refsHtml = "";
    if (Array.isArray(c.refs) && c.refs.length) {
      const patches = c.refs.filter(r => (r && r.tags || []).includes("Patch"));
      const others  = c.refs.filter(r => !(r && r.tags || []).includes("Patch")).slice(0, 20);
      if (patches.length)
        patchHtml = "<h6 class='mt-3' style='color:#02e8ee'>Patches / Fixes</h6><ul class='small'>"
          + patches.map(_refItem).join("") + "</ul>";
      if (others.length)
        refsHtml = "<h6 class='mt-3'>References</h6><ul class='small'>"
          + others.map(_refItem).join("") + "</ul>";
    }

    // EPSS — augment the shared badge with a percentile suffix when present.
    let epssHtml = "";
    if (c.epss_score != null) {
      const pctLabel = c.epss_percentile != null
        ? " · " + (c.epss_percentile * 100).toFixed(1) + " pctile"
        : "";
      const colour = window.epssColor(c.epss_score);
      const pct = (c.epss_score * 100).toFixed(2);
      epssHtml = '<span class="ms-2" style="color:' + colour
        + ';font-size:var(--text-xs);font-weight:600" '
        + 'title="EPSS: probability of exploitation in 30 days">EPSS '
        + pct + '%' + pctLabel + '</span>';
    }

    bodyEl.innerHTML =
      '<div class="mb-3">'
      + (c.is_kev ? '<span class="badge kev-badge me-2">KEV</span>' : '')
      + '<span class="badge severity-' + String(sev).replace(/[^A-Za-z0-9_-]/g, "") + '">'
      + escapeHtml(String(sev)) + (c.cvss_v3_score != null ? " · " + escapeHtml(String(c.cvss_v3_score)) : "") + "</span>"
      + epssHtml
      + (window.cvssAccessBadgeHtml && window.cvssAccessBadgeHtml(c.cvss_v3_vector)
          ? '<span class="ms-2">' + window.cvssAccessBadgeHtml(c.cvss_v3_vector) + '</span>'
          : '')
      + (c.cvss_v3_vector ? '<div class="small text-muted mt-1"><code>' + escapeHtml(c.cvss_v3_vector) + "</code></div>" : "")
      +      "</div>"
      + "<dl class='row small'>"
      +   '<dt class="col-sm-3">Published</dt>'
      +   '<dd class="col-sm-9">' + window.formatDate(c.published_date) + "</dd>"
      +   '<dt class="col-sm-3">Last modified</dt>'
      +   '<dd class="col-sm-9">' + window.formatDate(c.last_modified_date) + "</dd>"
      + "</dl>"
      + "<h6>Description</h6>"
      + '<p style="white-space:pre-wrap">' + escapeHtml(c.description || "") + "</p>"
      + affectedHtml
      + patchHtml
      + refsHtml
      + '<div id="ai-summary-wrap" class="mt-3 pt-2" style="border-top:1px solid rgba(128,128,128,0.2)">'
      +   '<div class="d-flex align-items-center gap-2" style="margin-bottom:4px">'
      +     '<span class="text-muted text-xs" style="letter-spacing:0.04em;text-transform:uppercase">⚡ AI Summary</span>'
      +     '<button id="ai-regen-btn" title="Regenerate" class="btn btn-link p-0 text-muted text-xs" style="line-height:1;opacity:0.6">↻</button>'
      +   '</div>'
      +   '<div id="ai-summary-body" class="small text-secondary" style="line-height:1.55">'
      +     '<span class="text-muted fst-italic">Analysing…</span>'
      +   '</div>'
      + '</div>';

    function fetchAiSummary(force) {
      const el = document.getElementById("ai-summary-body");
      const btn = document.getElementById("ai-regen-btn");
      if (el) el.innerHTML = '<span class="text-muted fst-italic">Analysing…</span>';
      if (btn) btn.disabled = true;
      const url = "/api/cves/" + encodeURIComponent(cveId) + "/ai-analysis" + (force ? "?force=true" : "");
      window.api(url, { method: "POST" })
        .then(r => r.ok ? r.json() : null)
        .then(d => {
          const el = document.getElementById("ai-summary-body");
          if (!el) return;
          if (!d) { el.innerHTML = ""; document.getElementById("ai-summary-wrap").style.display = "none"; return; }
          el.textContent = d.summary;
          const btn = document.getElementById("ai-regen-btn");
          if (btn) btn.disabled = false;
        })
        .catch(() => {
          const wrap = document.getElementById("ai-summary-wrap");
          if (wrap) wrap.style.display = "none";
        });
    }

    // Auto-fetch AI summary (non-blocking — modal already shown)
    fetchAiSummary(false);

    const regenBtn = document.getElementById("ai-regen-btn");
    if (regenBtn) regenBtn.addEventListener("click", () => fetchAiSummary(true));

    // Change History section — built with DOM API to keep CSP-safe
    const histWrap = document.createElement("div");
    histWrap.className = "mt-3 pt-2";
    histWrap.style.cssText = "border-top:1px solid rgba(128,128,128,0.2)";

    const histToggle = document.createElement("span");
    histToggle.className = "text-muted text-xs";
    histToggle.style.cssText = "letter-spacing:0.04em;text-transform:uppercase;cursor:pointer;user-select:none";
    histToggle.textContent = "▸ Change History";
    histWrap.appendChild(histToggle);

    const histBody = document.createElement("div");
    histBody.className = "d-none";
    histWrap.appendChild(histBody);
    bodyEl.appendChild(histWrap);

    let _histLoaded = false;
    histToggle.addEventListener("click", () => {
      const open = histBody.classList.toggle("d-none") === false;
      histToggle.textContent = (open ? "▾" : "▸") + " Change History";
      if (open && !_histLoaded) {
        _histLoaded = true;
        histBody.textContent = "Loading…";
        window.api("/api/cves/" + encodeURIComponent(cveId) + "/history")
          .then(r => r.ok ? r.json() : [])
          .then(rows => {
            histBody.textContent = "";
            if (!rows.length) {
              const em = document.createElement("em");
              em.className = "text-muted small";
              em.textContent = "No recorded changes for this CVE.";
              histBody.appendChild(em);
              return;
            }
            const table = document.createElement("table");
            table.className = "table table-sm table-hover mt-2 mb-0 small";
            const thead = document.createElement("thead");
            thead.className = "table-light";
            const hrow = document.createElement("tr");
            ["Field", "Old", "New", "Date"].forEach(h => {
              const th = document.createElement("th");
              th.textContent = h;
              hrow.appendChild(th);
            });
            thead.appendChild(hrow);
            table.appendChild(thead);
            const tbody = document.createElement("tbody");
            rows.forEach(row => {
              const tr = document.createElement("tr");
              [row.field, row.old || "—", row.new || "—",
               window.parseUtc(row.changed_at).toLocaleString()].forEach((val, i) => {
                const td = document.createElement("td");
                td.textContent = val;
                if (i === 1) td.className = "text-muted";
                if (i === 3) td.className = "text-muted";
                tr.appendChild(td);
              });
              tbody.appendChild(tr);
            });
            table.appendChild(tbody);
            histBody.appendChild(table);
          })
          .catch(() => { histBody.textContent = "Could not load history."; });
      }
    });
  };

  // Delegate clicks: any element with data-cve attribute opens the CVE modal.
  document.addEventListener("click", (e) => {
    const link = e.target.closest("[data-cve]");
    if (!link) return;
    e.preventDefault();
    window.openCveDetail(link.getAttribute("data-cve"));
  });

  // Dark mode toggle
  (function () {
    const toggle = document.getElementById("theme-toggle");
    if (!toggle) return;
    const moon = document.getElementById("theme-icon-moon");
    const sun  = document.getElementById("theme-icon-sun");
    function apply(theme) {
      document.documentElement.setAttribute("data-bs-theme", theme);
      document.documentElement.setAttribute("data-theme", theme);
      document.documentElement.style.colorScheme = theme;
      if (moon) moon.classList.toggle("d-none", theme === "dark");
      if (sun)  sun.classList.toggle("d-none",  theme !== "dark");
      toggle.title = theme === "dark" ? "Switch to light mode" : "Switch to dark mode";
      // aria-pressed reflects whether dark mode is currently active, so
      // screen readers announce "toggle button, pressed/not pressed".
      toggle.setAttribute("aria-pressed", theme === "dark" ? "true" : "false");
      localStorage.setItem("cve_theme", theme);
    }
    const stored = localStorage.getItem("cve_theme") || "light";
    apply(stored);
    toggle.addEventListener("click", () => {
      apply(document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark");
    });
  })();

  /**
   * Wires CPE-catalog typeahead onto a search input + dropdown container.
   * On pick, calls the supplied callback with {vendor, product, cpe_prefix}.
   */
  window.wireCpeTypeahead = function ({ searchInput, resultsEl, onPick }) {
    let timer;
    function hide() { resultsEl.classList.remove("show"); }
    function show() { resultsEl.classList.add("show"); }
    searchInput.addEventListener("input", () => {
      const q = searchInput.value.trim();
      clearTimeout(timer);
      if (q.length < 2) { resultsEl.innerHTML = ""; hide(); return; }
      timer = setTimeout(async () => {
        const r = await window.api(
          "/api/assets/cpe-suggestions?q=" + encodeURIComponent(q)
        );
        if (!r.ok) { hide(); return; }
        const rows = await r.json();
        if (!rows.length) {
          resultsEl.innerHTML =
            '<span class="dropdown-item-text text-muted small">No matches.</span>';
          show();
          return;
        }
        resultsEl.innerHTML = rows.map((r, i) => {
          const title = (r.titles && r.titles[0]) || "";
          return '<a class="dropdown-item" href="#" data-i="' + i + '">'
            + '<div><strong>' + escapeHtml(r.vendor || "") + '</strong> &middot; ' + escapeHtml(r.product || "") + '</div>'
            + (title ? '<div class="small text-muted">' + escapeHtml(title) + '</div>' : '')
            + '</a>';
        }).join("");
        show();
        resultsEl.querySelectorAll("a.dropdown-item").forEach(a => {
          a.addEventListener("click", (ev) => {
            ev.preventDefault();
            const idx = parseInt(a.dataset.i, 10);
            onPick(rows[idx]);
            searchInput.value = rows[idx].vendor + " · " + rows[idx].product;
            hide();
          });
        });
      }, 250);
    });
    document.addEventListener("click", (e) => {
      if (e.target !== searchInput && !resultsEl.contains(e.target)) hide();
    });
  };

  // ── Scan notifications ────────────────────────────────────────────────────
  (function () {
    var badge = document.getElementById("notif-badge");
    var list  = document.getElementById("notif-list");
    var toggle = document.getElementById("notif-toggle");
    if (!badge || !list || !toggle) return;
    var _prevUnread = 0;

    async function loadNotifications() {
      var res = await api("/api/notifications");
      if (!res.ok) return;
      var data = await res.json();

      if (data.unread > 0) {
        badge.textContent = data.unread;
        badge.classList.remove("d-none");
        if (data.unread > _prevUnread) {
          badge.classList.remove("count-flash");
          void badge.offsetWidth;
          badge.classList.add("count-flash");
          badge.addEventListener("animationend", () => badge.classList.remove("count-flash"), { once: true });
        }
      } else {
        badge.classList.add("d-none");
      }
      _prevUnread = data.unread;

      list.innerHTML = "";
      if (!data.items.length) {
        list.innerHTML = '<li><div class="px-3 py-3 text-muted small">No new findings in the last 7 days.</div></li>';
        return;
      }

      // Separate summary rows for vulnerabilities and intel
      if (data.total_vulnerabilities > 0) {
        var vulnSum = document.createElement("li");
        vulnSum.className = "border-bottom";
        vulnSum.innerHTML =
          '<div class="px-3 py-2 small d-flex justify-content-between align-items-center">' +
          '<span class="fw-semibold" style="color:var(--sev-critical)">Asset Vulnerabilities</span>' +
          '<span class="badge bg-danger">' + data.total_vulnerabilities + ' total · 7d</span>' +
          '</div>';
        list.appendChild(vulnSum);
      }
      if (data.total_intel > 0) {
        var intelSum = document.createElement("li");
        intelSum.className = "border-bottom";
        intelSum.innerHTML =
          '<div class="px-3 py-2 small d-flex justify-content-between align-items-center">' +
          '<span class="text-primary fw-semibold">CVE Intel</span>' +
          '<span class="badge bg-primary">' + data.total_intel + ' total · 7d</span>' +
          '</div>';
        list.appendChild(intelSum);
      }
      if (data.total_advisories > 0) {
        var ghsaSum = document.createElement("li");
        ghsaSum.className = "border-bottom";
        ghsaSum.innerHTML =
          '<div class="px-3 py-2 small d-flex justify-content-between align-items-center">' +
          '<span class="fw-semibold" style="color:#0891b2">GitHub Advisories</span>' +
          '<span class="badge badge-ghsa">' + data.total_advisories + ' total · 7d</span>' +
          '</div>';
        list.appendChild(ghsaSum);
      }

      data.items.forEach(function (n) {
        var li = document.createElement("li");
        li.className = "border-bottom" + (n.is_unread ? " notif-unread" : "");
        var rows = '';
        if (n.new_vulnerabilities > 0) {
          rows += '<div class="d-flex justify-content-between align-items-center mb-1">' +
            '<span class="small text-muted">Asset Vulnerabilities</span>' +
            '<span class="badge bg-danger">' + n.new_vulnerabilities + ' new</span>' +
            '</div>';
        }
        if (n.new_intel > 0) {
          rows += '<div class="d-flex justify-content-between align-items-center mb-1">' +
            '<span class="small text-muted">CVE Intel</span>' +
            '<span class="badge bg-primary">' + n.new_intel + ' new</span>' +
            '</div>';
        }
        if (n.escalated_vulnerabilities > 0) {
          rows += '<div class="d-flex justify-content-between align-items-center mb-1">' +
            '<span class="small text-muted">Severity Changes</span>' +
            '<span class="badge bg-warning text-dark">' + n.escalated_vulnerabilities + ' updated</span>' +
            '</div>';
        }
        if (n.new_kev_matches > 0) {
          rows += '<div class="d-flex justify-content-between align-items-center mb-1">' +
            '<span class="small text-muted">New KEV</span>' +
            '<span class="badge bg-danger">' + n.new_kev_matches + ' added</span>' +
            '</div>';
        }
        if (n.new_advisories > 0) {
          rows += '<div class="d-flex justify-content-between align-items-center mb-1">' +
            '<span class="small text-muted">GitHub Advisories</span>' +
            '<span class="badge badge-ghsa">' + n.new_advisories + ' new</span>' +
            '</div>';
        }
        li.innerHTML =
          '<div class="px-3 py-2">' +
          '<div class="small text-muted mb-2">' + window.formatRelativeTime(n.created_at) + ' &middot; ' + window.escapeHtml(n.job_name) + '</div>' +
          rows +
          '</div>';
        list.appendChild(li);
      });
    }

    // Mark all as read when dropdown opens; clear badge immediately, but keep
    // .notif-unread highlight until the dropdown closes so the user can see what's new.
    toggle.addEventListener("show.bs.dropdown", function () {
      if (badge.classList.contains("d-none")) return;
      badge.classList.add("d-none");
      api("/api/notifications/mark-read", { method: "POST" });
    });
    toggle.addEventListener("hidden.bs.dropdown", function () {
      list.querySelectorAll(".notif-unread").forEach(function (el) {
        el.classList.remove("notif-unread");
      });
    });

    window._loadNotifications = loadNotifications;

    document.addEventListener("DOMContentLoaded", function () {
      loadNotifications();
      setInterval(() => { if (!document.hidden) loadNotifications(); }, 60000);
    });
  })();

  // ── Operational alert banner ──────────────────────────────────────────────
  (function () {
    var banner   = document.getElementById("alert-banner");
    var bannerTx = document.getElementById("alert-banner-text");
    var closeBtn = document.getElementById("alert-banner-close");
    if (!banner || !bannerTx) return;

    var _dismissedKey = "alert_banner_dismissed_until";

    function _dismissed() {
      var until = parseInt(sessionStorage.getItem(_dismissedKey) || "0", 10);
      return Date.now() < until;
    }

    function _showBanner(alertList) {
      if (!alertList.length || _dismissed()) { banner.classList.add("d-none"); return; }
      var errors   = alertList.filter(function (a) { return a.level === "error"; });
      var warnings = alertList.filter(function (a) { return a.level === "warning"; });
      var top = errors.length ? errors[0] : warnings[0];
      var rest = alertList.length - 1;
      var text = top.message + (rest > 0 ? "  (+" + rest + " more — see Admin → Jobs)" : "");
      bannerTx.textContent = text;
      banner.classList.remove("d-none", "level-error", "level-warning");
      banner.classList.add(errors.length ? "level-error" : "level-warning");
    }

    async function checkAlerts() {
      if (_dismissed()) return;
      var res = await api("/api/alerts");
      if (!res.ok) return;
      _showBanner(await res.json());
    }

    if (closeBtn) {
      closeBtn.addEventListener("click", function () {
        banner.classList.add("d-none");
        // suppress for 30 minutes
        sessionStorage.setItem(_dismissedKey, String(Date.now() + 30 * 60 * 1000));
      });
    }

    document.addEventListener("DOMContentLoaded", function () {
      checkAlerts();
      setInterval(() => { if (!document.hidden) checkAlerts(); }, 5 * 60 * 1000);
    });
  })();

  // ── Breadcrumb API ────────────────────────────────────────────────────────
  const _PAGE_TITLES = {
    "/dashboard":      ["Dashboard"],
    "/assets":         ["Assets"],
    "/matches":        ["Vulnerabilities"],
    "/news":           ["CVE Intel"],
    "/github":         ["GitHub Advisories"],
    "/kernels":        ["Kernels"],
    "/admin/users":    ["Admin", "Users"],
    "/admin/settings": ["Admin", "Settings"],
    "/admin/schedule": ["Admin", "Schedule"],
    "/admin/jobs":     ["Admin", "Jobs"],
    "/admin/audit":    ["Admin", "Audit Log"],
    "/admin/sessions": ["Admin", "Sessions"],
    "/change-password":["Change Password"],
  };

  window.setBreadcrumb = function (parts) {
    var el = document.getElementById("toolbar-breadcrumb");
    if (!el) return;
    el.innerHTML = parts.map(function (p, i) {
      var sep = i > 0 ? '<span class="bc-sep">/</span>' : "";
      if (typeof p === "object" && p !== null) {
        if (p.href) {
          return sep + '<a href="' + escapeHtml(p.href) + '" class="bc-part">' + escapeHtml(p.label || "") + "</a>";
        }
        return sep + '<span class="bc-part">' + escapeHtml(p.label || "") + "</span>";
      }
      return sep + '<span class="bc-part">' + escapeHtml(String(p)) + "</span>";
    }).join("");
  };

  document.addEventListener("DOMContentLoaded", function () {
    var path = location.pathname;
    var parts = _PAGE_TITLES[path];
    if (!parts) {
      // asset detail: /assets/123
      var m = path.match(/^\/assets\/(\d+)$/);
      if (m) parts = [{ label: "Assets", href: "/assets" }, "Loading…"];
    }
    if (parts) window.setBreadcrumb(parts);
  });

  // ── Row density toggle ────────────────────────────────────────────────────
  (function () {
    var DENSITY_KEY = "row_density";
    var DENSITIES = ["default", "compact", "spacious"];
    var LABELS = { default: "Default density", compact: "Compact density", spacious: "Spacious density" };

    function applyDensity(d) {
      document.body.setAttribute("data-density", d);
      var btn = document.getElementById("density-toggle");
      if (btn) btn.title = LABELS[d] + " (click to cycle)";
      localStorage.setItem(DENSITY_KEY, d);
    }

    var stored = localStorage.getItem(DENSITY_KEY) || "default";
    applyDensity(stored);

    document.addEventListener("DOMContentLoaded", function () {
      var btn = document.getElementById("density-toggle");
      if (!btn) return;
      applyDensity(localStorage.getItem(DENSITY_KEY) || "default");
      btn.addEventListener("click", function () {
        var cur = document.body.getAttribute("data-density") || "default";
        var next = DENSITIES[(DENSITIES.indexOf(cur) + 1) % DENSITIES.length];
        applyDensity(next);
      });
    });
  })();

  // ── Global search (⌘K) ───────────────────────────────────────────────────
  (function () {
    var overlay, input, results, emptyEl;
    var _timer = null, _items = [], _sel = -1;

    var PAGES = [
      { label: "Dashboard",         href: "/dashboard",       icon: "grid" },
      { label: "Assets",            href: "/assets",          icon: "server" },
      { label: "Vulnerabilities",   href: "/matches",         icon: "shield" },
      { label: "CVE Intel",         href: "/news",            icon: "news" },
      { label: "GitHub Advisories", href: "/github",          icon: "shield" },
      { label: "Kernels",           href: "/kernels",         icon: "shield" },
      { label: "Users",             href: "/admin/users",     icon: "admin" },
      { label: "Settings",          href: "/admin/settings",  icon: "admin" },
      { label: "Schedule",          href: "/admin/schedule",  icon: "admin" },
      { label: "Jobs",              href: "/admin/jobs",       icon: "admin" },
      { label: "Audit Log",         href: "/admin/audit",      icon: "admin" },
      { label: "Sessions",          href: "/admin/sessions",   icon: "admin" },
    ];

    function open() {
      overlay.classList.add("open");
      input.focus();
      input.select();
    }
    function close() {
      overlay.classList.remove("open");
      input.blur();
    }

    function navigate(href) {
      close();
      location.href = href;
    }

    function svgIcon(type) {
      if (type === "grid") return '<path d="M1 1h6v6H1V1zm0 8h6v6H1V9zm8-8h6v6H9V1zm0 8h6v6H9V9z"/>';
      if (type === "server") return '<path d="M1 2.5A1.5 1.5 0 0 1 2.5 1h11A1.5 1.5 0 0 1 15 2.5v3A1.5 1.5 0 0 1 13.5 7h-11A1.5 1.5 0 0 1 1 5.5v-3zm0 5A1.5 1.5 0 0 1 2.5 7h11A1.5 1.5 0 0 1 15 8.5v3A1.5 1.5 0 0 1 13.5 13h-11A1.5 1.5 0 0 1 1 11.5v-3z"/>';
      if (type === "shield") return '<path d="M8 .5a.5.5 0 0 1 .45.28l7 14A.5.5 0 0 1 15 15H1a.5.5 0 0 1-.45-.72l7-14A.5.5 0 0 1 8 .5zM8 2.72 1.67 14h12.66L8 2.72zM7.5 6v4a.5.5 0 0 0 1 0V6a.5.5 0 0 0-1 0zm.5 6.5a.5.5 0 1 0 0-1 .5.5 0 0 0 0 1z"/>';
      if (type === "news") return '<path d="M0 2.5A1.5 1.5 0 0 1 1.5 1h11A1.5 1.5 0 0 1 14 2.5v.5H0v-.5zM0 4h14v9.5a1.5 1.5 0 0 1-1.5 1.5h-11A1.5 1.5 0 0 1 0 13.5V4zm3 2.5a.5.5 0 0 0 0 1h8a.5.5 0 0 0 0-1H3zm0 2a.5.5 0 0 0 0 1h8a.5.5 0 0 0 0-1H3zm0 2a.5.5 0 0 0 0 1h5a.5.5 0 0 0 0-1H3z"/>';
      if (type === "admin") return '<path d="M8 4.754a3.246 3.246 0 1 0 0 6.492 3.246 3.246 0 0 0 0-6.492zM5.754 8a2.246 2.246 0 1 1 4.492 0 2.246 2.246 0 0 1-4.492 0z"/><path d="M9.796 1.343c-.527-1.79-3.065-1.79-3.592 0l-.094.319a.873.873 0 0 1-1.255.52l-.292-.16c-1.64-.892-3.433.902-2.54 2.541l.159.292a.873.873 0 0 1-.52 1.255l-.319.094c-1.79.527-1.79 3.065 0 3.592l.319.094a.873.873 0 0 1 .52 1.255l-.16.292c-.892 1.64.901 3.434 2.541 2.54l.292-.159a.873.873 0 0 1 1.255.52l.094.319c.527 1.79 3.065 1.79 3.592 0l.094-.319a.873.873 0 0 1 1.255-.52l.292.16c1.64.893 3.434-.902 2.54-2.541l-.159-.292a.873.873 0 0 1 .52-1.255l.319-.094c1.79-.527 1.79-3.065 0-3.592l-.319-.094a.873.873 0 0 1-.52-1.255l.16-.292c.893-1.64-.902-3.433-2.541-2.54l-.292.159a.873.873 0 0 1-1.255-.52l-.094-.319z"/>';
      return '<circle cx="8" cy="8" r="5"/>';
    }

    function renderItem(cfg) {
      var icon = '<svg width="14" height="14" viewBox="0 0 16 16" fill="currentColor">' + svgIcon(cfg.icon) + '</svg>';
      var badge = cfg.badge
        ? '<span class="badge severity-' + escapeHtml(cfg.badge) + ' ms-1">' + escapeHtml(cfg.badge) + '</span>'
        : '';
      var kev = cfg.kev ? '<span class="badge kev-badge ms-1">KEV</span>' : '';
      return '<div class="search-item" data-href="' + escapeHtml(cfg.href || "#") + '">'
        + '<span class="search-icon">' + icon + '</span>'
        + '<span class="search-text">'
        +   '<span class="search-label">' + escapeHtml(cfg.label) + badge + kev + '</span>'
        +   (cfg.sub ? '<span class="search-sub">' + escapeHtml(cfg.sub) + '</span>' : '')
        + '</span>'
        + '<span class="search-enter-hint">↵</span>'
        + '</div>';
    }

    function buildResults(data, q) {
      _items = [];
      var html = '';

      // Pages
      var pageMatches = PAGES.filter(function (p) {
        return p.label.toLowerCase().indexOf(q.toLowerCase()) !== -1;
      });
      if (pageMatches.length) {
        html += '<div class="search-group"><div class="search-group-label">Pages</div>';
        pageMatches.forEach(function (p) {
          _items.push({ href: p.href });
          html += renderItem({ label: p.label, icon: p.icon, href: p.href });
        });
        html += '</div>';
      }

      // Assets
      if (data && data.assets && data.assets.length) {
        html += '<div class="search-group"><div class="search-group-label">Assets</div>';
        data.assets.forEach(function (a) {
          _items.push({ href: a.href });
          html += renderItem({ label: a.label, sub: a.sub, icon: "server", href: a.href });
        });
        html += '</div>';
      }

      // CVEs
      if (data && data.cves && data.cves.length) {
        html += '<div class="search-group"><div class="search-group-label">CVEs</div>';
        data.cves.forEach(function (c) {
          _items.push({ cve: c.id });
          html += renderItem({ label: c.id, sub: c.label, icon: "shield",
                               badge: c.severity, kev: c.is_kev, href: null });
        });
        html += '</div>';
      }

      if (!html) {
        emptyEl.classList.remove("d-none");
        results.innerHTML = '';
        results.appendChild(emptyEl);
      } else {
        emptyEl.classList.add("d-none");
        results.innerHTML = html;
        // Attach click handlers
        results.querySelectorAll(".search-item").forEach(function (el, idx) {
          el.addEventListener("click", function () { selectItem(idx); });
          el.addEventListener("mouseenter", function () {
            _sel = idx;
            highlight();
          });
        });
      }
      _sel = -1;
    }

    function highlight() {
      results.querySelectorAll(".search-item").forEach(function (el, i) {
        el.classList.toggle("si-selected", i === _sel);
        if (i === _sel) el.scrollIntoView({ block: "nearest" });
      });
    }

    function selectItem(idx) {
      var item = _items[idx];
      if (!item) return;
      if (item.cve) { window.openCveDetail && window.openCveDetail(item.cve); close(); }
      else if (item.href) navigate(item.href);
    }

    var _searchSeq = 0;
    async function doSearch(q) {
      q = q.trim();
      const mySeq = ++_searchSeq;
      if (q.length < 2) {
        buildResults(null, q);
        return;
      }
      try {
        var r = await window.api("/api/search?q=" + encodeURIComponent(q));
        if (mySeq !== _searchSeq) return;
        if (r.ok) {
          const d = await r.json();
          if (mySeq !== _searchSeq) return;
          buildResults(d, q);
        }
      } catch (_) {}
    }

    document.addEventListener("DOMContentLoaded", function () {
      overlay = document.getElementById("search-overlay");
      input   = document.getElementById("search-q");
      results = document.getElementById("search-results");
      emptyEl = document.getElementById("search-empty");
      if (!overlay) return;

      // Open on ⌘K / Ctrl+K
      document.addEventListener("keydown", function (e) {
        if ((e.metaKey || e.ctrlKey) && e.key === "k") {
          e.preventDefault();
          overlay.classList.contains("open") ? close() : open();
        }
        if (e.key === "Escape" && overlay.classList.contains("open")) { e.preventDefault(); close(); }
      });

      // Search trigger button
      var trigger = document.getElementById("search-trigger");
      if (trigger) trigger.addEventListener("click", open);

      // Overlay background click closes
      overlay.addEventListener("click", function (e) {
        if (e.target === overlay) close();
      });

      input.addEventListener("input", function () {
        clearTimeout(_timer);
        _timer = setTimeout(function () { doSearch(input.value); }, 250);
      });

      input.addEventListener("keydown", function (e) {
        var els = results.querySelectorAll(".search-item");
        if (!els.length) return;
        if (e.key === "ArrowDown") {
          e.preventDefault();
          _sel = Math.min(_sel + 1, _items.length - 1);
          highlight();
        } else if (e.key === "ArrowUp") {
          e.preventDefault();
          _sel = Math.max(_sel - 1, 0);
          highlight();
        } else if (e.key === "Enter") {
          e.preventDefault();
          if (_sel >= 0) selectItem(_sel);
          else if (_items.length > 0) selectItem(0);
        }
      });

      buildResults(null, "");
    });
  })();

  // ── Interactive particle-dash wordmark signature (Login & Sidebar Brand) ──
  window.mountSignature = function mountSignature(container, options = {}) {
    if (!container || typeof ResizeObserver === "undefined") {
      return () => {};
    }

    let markEl = container.querySelector(".footer-signature-mark");
    if (!markEl) {
      markEl = document.createElement("span");
      markEl.className = "footer-signature-mark";
      markEl.style.display = "block";
      markEl.style.width = "100%";
      container.appendChild(markEl);
    }

    const alphaSteps = 12;
    let colorPalette = [];
    const resolvePalette = () => {
      const isDark =
        (document.documentElement.getAttribute("data-theme") ||
          document.documentElement.getAttribute("data-bs-theme") ||
          "light") === "dark";
      const baseColor = options.baseColor || (isDark ? [245, 245, 247] : [29, 29, 31]);
      const activeColor = options.activeColor || (isDark ? [255, 69, 58] : [255, 59, 48]);
      colorPalette = [0, 0.45, 0.75, 1].map((t) => {
        const rgb = baseColor.map((c, idx) => Math.round(c + (activeColor[idx] - c) * t));
        return `rgb(${rgb[0]} ${rgb[1]} ${rgb[2]})`;
      });
    };
    resolvePalette();

    const textStr =
      options.text !== undefined
        ? options.text
        : (container.dataset.signatureText || markEl.textContent || "KRABBE").trim().toUpperCase();
    const align = options.align || container.dataset.signatureAlign || "center";
    const [vbWidth, vbHeight] = options.viewBox || (align === "left" ? [760, 170] : [920, 190]);
    const svgSrc = options.src || "";
    const eventTarget =
      options.events ||
      container.closest("#login-hero") ||
      container.closest("#sidebar-header") ||
      container.closest("footer") ||
      container;

    const prefersReducedMotion = () =>
      window.matchMedia ? window.matchMedia("(prefers-reduced-motion: reduce)") : null;
    const isMotionAllowed = () =>
      document.documentElement.dataset.motion !== "off" &&
      !(prefersReducedMotion() && prefersReducedMotion().matches);

    let cachedPathsPromise = null;

    function loadWordmarkPaths(src) {
      if (textStr) {
        return Promise.resolve([]);
      }
      if (cachedPathsPromise) return cachedPathsPromise;

      const parsePaths = (svgText) => {
        const parsed = [...svgText.matchAll(/\sd="([^"]+)"/g)].map(
          (m) => new Path2D(m[1])
        );
        if (!parsed.length) throw new Error("wordmark has no paths");
        return parsed;
      };

      if (src.trim().startsWith("<")) {
        try {
          cachedPathsPromise = Promise.resolve(parsePaths(src));
        } catch (err) {
          cachedPathsPromise = null;
          return Promise.reject(err);
        }
        return cachedPathsPromise;
      }

      cachedPathsPromise = fetch(src, { credentials: "same-origin" })
        .then((res) => {
          if (!res.ok) throw new Error(`wordmark ${res.status}`);
          return res.text();
        })
        .then(parsePaths)
        .catch((err) => {
          cachedPathsPromise = null;
          throw err;
        });

      return cachedPathsPromise;
    }

    function buildDashGrid(paths, width, height) {
      const isCompact = height < 90;
      const isPhone = width < 600;
      const sampleScale = isCompact ? 2 : 1;
      const sWidth = Math.max(1, Math.round(width * sampleScale));
      const sHeight = Math.max(1, Math.round(height * sampleScale));
      const rowStep = isCompact ? 3 : isPhone ? 3 : 4;
      const lowSpec =
        (navigator.hardwareConcurrency || 8) <= 4 ||
        (navigator.deviceMemory || 8) <= 4;
      const maxDashes = Math.round(
        (isPhone ? 1800 : width < 1000 ? 3600 : 7000) * (lowSpec ? 0.6 : 1)
      );

      const offscreen = document.createElement("canvas");
      offscreen.width = sWidth;
      offscreen.height = sHeight;
      const octx = offscreen.getContext("2d", { willReadFrequently: true });
      if (!octx) throw new Error("no 2d context");

      octx.scale(sWidth / vbWidth, sHeight / vbHeight);
      octx.fillStyle = "#fff";

      if (textStr) {
        octx.font =
          options.font ||
          `900 ${Math.round(vbHeight * (align === "left" ? 0.8 : 0.78))}px "IBM Plex Sans", system-ui, sans-serif`;
        octx.textAlign = align === "left" ? "left" : "center";
        octx.textBaseline = "middle";
        const xPos = align === "left" ? 4 : vbWidth / 2;
        octx.fillText(textStr, xPos, vbHeight * 0.52);
      } else {
        for (const path of paths) {
          octx.fill(path, "evenodd");
        }
      }

      const imgData = octx.getImageData(0, 0, sWidth, sHeight).data;
      const sampleAlpha = (x, y) =>
        x < 0 || y < 0 || x >= sWidth || y >= sHeight
          ? 0
          : imgData[(y * sWidth + x) * 4 + 3] / 255;

      const verticalFade = (y) => {
        const ratio = y / sHeight;
        if (isCompact) {
          return ratio < 0.65 ? 1 : Math.max(0.55, 1 - (ratio - 0.65) * 1.1);
        }
        return ratio < 0.2 ? 1 : Math.max(0, 1 - (ratio - 0.2) / 0.8);
      };

      let colStep = isCompact ? 3 : isPhone ? 3 : 4;
      for (;;) {
        const hx = [];
        const hy = [];
        const base = [];
        for (let y = 0; y < sHeight; y += rowStep) {
          const vFade = verticalFade(y + 0.5);
          if (vFade < 0.04) break;
          for (let x = 0; x < sWidth; x += colStep) {
            const alpha =
              Math.max(
                sampleAlpha(x, y),
                sampleAlpha(x + 1, y),
                sampleAlpha(x + (colStep >> 1), y)
              ) * vFade;
            if (alpha >= 0.06) {
              hx.push(x / sampleScale);
              hy.push(y / sampleScale);
              base.push(alpha);
            }
          }
        }
        if (hx.length <= maxDashes || colStep >= 10) {
          return {
            hx: Float32Array.from(hx),
            hy: Float32Array.from(hy),
            base: Float32Array.from(base),
            dash: isCompact
              ? Math.max(1.25, (colStep - 1) / sampleScale)
              : Math.max(2, colStep - (isPhone ? 1 : 1.5)),
            row: rowStep / sampleScale,
            phone: isPhone,
            compact: isCompact,
          };
        }
        colStep += 1;
      }
    }

    const minFrameInterval =
      document.documentElement.dataset.renderEngine === "gecko" ||
      /Firefox\//.test(navigator.userAgent)
        ? 30
        : 0;
    const renderEngine = document.documentElement.dataset.renderEngine;
    const ua = navigator.userAgent;
    const isWebKit = renderEngine
      ? renderEngine === "webkit"
      : /AppleWebKit\//.test(ua) &&
        (/(?:iPhone|iPad|iPod)/.test(ua) ||
          !/(?:Chrome|Chromium|CriOS|Edg|OPR)\//.test(ua));

    let canvas = null;
    let ctx = null;
    let paths = null;
    let grid = null;
    let dashCount = 0;
    let offsetX, offsetY, velX, velY, heat, wakeTime, bucketIndex;

    const bucketCounts = new Int32Array(4 * alphaSteps);
    const bucketOffsets = new Int32Array(4 * alphaSteps);

    let width = 0;
    let height = 0;
    let dpr = 1;
    let motionEnabled = false;
    let isIntersecting = false;
    let isBuilt = false;
    let isRevealed = false;
    let rafId = 0;
    let lastFrameTime = 0;
    let elapsed = 0;
    let isDestroyed = false;
    let canvasRect = null;
    let sortedIndices = null;

    const pointer = { x: 0, y: 0, cx: 0, cy: 0, on: false };
    const shockwaves = [];

    const setRunningAttr = (running) => {
      const val = String(running);
      if (container.dataset.signatureRunning !== val) {
        container.dataset.signatureRunning = val;
      }
    };

    const ensureCanvas = () => {
      if (canvas) return true;
      canvas = document.createElement("canvas");
      canvas.setAttribute("aria-hidden", "true");
      canvas.className = "footer-signature-field";
      Object.assign(canvas.style, {
        position: "absolute",
        left: "0",
        top: "50%",
        transform: "translateY(-50%)",
        width: "100%",
        pointerEvents: "none",
        opacity: "0",
      });
      ctx = canvas.getContext("2d", { alpha: true });
      if (!ctx) {
        canvas = null;
        return false;
      }
      if (getComputedStyle(container).position === "static") {
        container.style.position = "relative";
      }
      container.appendChild(canvas);
      return true;
    };

    const fallbackStatic = () => {
      markEl.style.transition = "";
      markEl.style.opacity = "";
      if (canvas) {
        canvas.remove();
        canvas = null;
        ctx = null;
      }
      isBuilt = false;
      container.dataset.signature = "static";
    };

    const rebuild = () => {
      const w = Math.round(markEl.clientWidth || container.clientWidth);
      const ratio = Math.min(window.devicePixelRatio || 1, 2);
      if (!w || !paths || !canvas) return;
      if (isBuilt && w === width && ratio === dpr) return;

      width = w;
      height = Math.max(24, Math.round((width * vbHeight) / vbWidth));
      dpr = ratio;
      canvas.width = Math.round(width * dpr);
      canvas.height = Math.round(height * dpr);
      canvas.style.height = `${height}px`;

      grid = buildDashGrid(paths, width, height);
      dashCount = grid.hx.length;
      offsetX = new Float32Array(dashCount);
      offsetY = new Float32Array(dashCount);
      velX = new Float32Array(dashCount);
      velY = new Float32Array(dashCount);
      heat = new Float32Array(dashCount);
      wakeTime = new Float32Array(dashCount);
      bucketIndex = new Int32Array(dashCount);

      if (!isRevealed) {
        for (let i = 0; i < dashCount; i++) {
          const rx = Math.random() + Math.random() + Math.random() - 1.5;
          const ry = Math.random() + Math.random() + Math.random() - 1.5;
          offsetX[i] = rx * width * 0.18;
          offsetY[i] = ry * height * 0.9;
          wakeTime[i] = (grid.hx[i] / width) * 650 + Math.random() * 320;
        }
      }

      isBuilt = true;
      container.dataset.signature = "live";
      container.dataset.signatureDashes = String(dashCount);
      renderFrame(elapsed);
    };

    const stepPhysics = (dt) => {
      const timeScale = Math.min(3, dt / 16.667);
      const { hx, hy } = grid;
      const damping = 0.19;
      const repelRadius = grid.compact ? 42 : grid.phone ? 64 : 96;
      const repelStrength = grid.compact ? 1.15 : grid.phone ? 1.4 : 1.8;
      const px = pointer.x;
      const py = pointer.y;
      const pointerActive = pointer.on;
      const coolRate = Math.pow(0.93, timeScale);
      let activeParticles = 0;

      for (let i = 0; i < dashCount; i++) {
        if (elapsed < wakeTime[i]) continue;

        let ax = -0.018 * offsetX[i] - damping * velX[i];
        let ay = -0.018 * offsetY[i] - damping * velY[i];
        const curX = hx[i] + offsetX[i];
        const curY = hy[i] + offsetY[i];

        if (pointerActive) {
          const dx = curX - px;
          const dy = curY - py;
          if (dx < repelRadius && dx > -repelRadius && dy < repelRadius && dy > -repelRadius) {
            const dist = Math.sqrt(dx * dx + dy * dy) || 1;
            if (dist < repelRadius) {
              const falloff = 1 - dist / repelRadius;
              const force = falloff * falloff * repelStrength;
              ax += (dx / dist) * force;
              ay += (dy / dist) * force * 0.8;
              if (falloff > heat[i]) heat[i] = falloff;
            }
          }
        }

        for (let s = 0; s < shockwaves.length; s++) {
          const sw = shockwaves[s];
          const dx = curX - sw.x;
          const dy = curY - sw.y;
          const dist = Math.sqrt(dx * dx + dy * dy) || 1;
          const ringDist = Math.abs(dist - sw.r);
          if (ringDist < 22) {
            const impulse = (1 - ringDist / 22) * sw.power;
            ax += (dx / dist) * impulse * 1.6;
            ay += (dy / dist) * impulse * 1.1;
            if (impulse > heat[i]) heat[i] = Math.min(1, impulse);
          }
        }

        velX[i] += ax * timeScale;
        velY[i] += ay * timeScale;
        offsetX[i] += velX[i] * timeScale;
        offsetY[i] += velY[i] * timeScale;
        heat[i] *= coolRate;

        if (
          velX[i] > 0.02 ||
          velX[i] < -0.02 ||
          velY[i] > 0.02 ||
          velY[i] < -0.02 ||
          heat[i] > 0.02
        ) {
          activeParticles++;
        }
      }
      return activeParticles;
    };

    function getSortedBuffer(size) {
      if (!sortedIndices || sortedIndices.length < size) {
        sortedIndices = new Int32Array(size);
      }
      return sortedIndices;
    }

    function renderFrame(time) {
      if (!ctx || !grid) return;
      const { hx, hy, base, dash, row, compact } = grid;
      const bobAmplitude = row * (compact ? 0.16 : 0.22);
      const baseScale = compact ? 0.86 : 0.62;

      bucketCounts.fill(0);
      for (let i = 0; i < dashCount; i++) {
        let brightness;
        if (!isRevealed || time < wakeTime[i]) {
          brightness = base[i] * 0.1;
        } else {
          const introProgress = Math.min(1, (time - wakeTime[i]) / 460);
          const shimmer =
            0.84 + 0.16 * Math.sin(hx[i] * 0.02 - time * 0.0014 + hy[i] * 0.05);
          brightness =
            base[i] * (0.1 + 0.9 * introProgress) * shimmer * baseScale +
            heat[i] * 0.5;
        }
        const h = heat[i];
        const colorIdx = h > 0.62 ? 3 : h > 0.34 ? 2 : h > 0.12 ? 1 : 0;
        const alphaIdx = Math.min(alphaSteps - 1, (brightness * alphaSteps) | 0);
        bucketIndex[i] = colorIdx * alphaSteps + alphaIdx;
        bucketCounts[bucketIndex[i]]++;
      }

      let runningOffset = 0;
      for (let b = 0; b < bucketCounts.length; b++) {
        bucketOffsets[b] = runningOffset;
        runningOffset += bucketCounts[b];
      }

      const order = getSortedBuffer(dashCount);
      for (let i = 0; i < dashCount; i++) {
        order[bucketOffsets[bucketIndex[i]]++] = i;
      }

      ctx.setTransform(1, 0, 0, 1, 0, 0);
      ctx.clearRect(0, 0, canvas.width, canvas.height);

      const dashW = Math.max(1, Math.round(dash * dpr));
      const dashH = Math.max(1, Math.round(dpr));
      let startIdx = 0;

      for (let b = 0; b < bucketCounts.length; b++) {
        const count = bucketCounts[b];
        if (!count) continue;
        const alphaIdx = b % alphaSteps;
        const endIdx = startIdx + count;
        if (alphaIdx > 0) {
          ctx.globalAlpha = (alphaIdx + 0.5) / alphaSteps;
          ctx.fillStyle = colorPalette[(b / alphaSteps) | 0];
          if (!isWebKit) ctx.beginPath();
          for (let k = startIdx; k < endIdx; k++) {
            const idx = order[k];
            let y = hy[idx] + offsetY[idx];
            if (isRevealed) {
              y +=
                bobAmplitude *
                Math.sin(hx[idx] * 0.017 + hy[idx] * 0.004 - time * 0.0017);
            }
            const xPx = Math.round((hx[idx] + offsetX[idx]) * dpr);
            const yPx = Math.round(y * dpr);
            if (isWebKit) {
              ctx.fillRect(xPx, yPx, dashW, dashH);
            } else {
              ctx.rect(xPx, yPx, dashW, dashH);
            }
          }
          if (!isWebKit) ctx.fill();
        }
        startIdx = endIdx;
      }
      ctx.globalAlpha = 1;
    }

    const tick = (now) => {
      rafId = 0;
      if (!motionEnabled || !isIntersecting || document.hidden || !isBuilt) {
        setRunningAttr(false);
        lastFrameTime = 0;
        return;
      }
      if (lastFrameTime && now - lastFrameTime < minFrameInterval) {
        rafId = requestAnimationFrame(tick);
        return;
      }
      const dt = lastFrameTime ? Math.min(64, now - lastFrameTime) : 16;
      lastFrameTime = now;
      if (isRevealed) elapsed += dt;

      if (pointer.on || shockwaves.length) {
        canvasRect = canvas.getBoundingClientRect();
      }
      if (pointer.on && canvasRect) {
        pointer.x = pointer.cx - canvasRect.left;
        pointer.y = pointer.cy - canvasRect.top;
      }

      for (let i = shockwaves.length - 1; i >= 0; i--) {
        const sw = shockwaves[i];
        sw.age += dt;
        sw.r = sw.age * 0.55;
        sw.power = Math.max(0, 1 - sw.age / 1100);
        if (!sw.power) shockwaves.splice(i, 1);
      }

      if (isRevealed) stepPhysics(dt);
      renderFrame(elapsed);
      setRunningAttr(true);
      rafId = requestAnimationFrame(tick);
    };

    const startLoop = () => {
      if (motionEnabled && isIntersecting && isBuilt && !rafId && !document.hidden) {
        rafId = requestAnimationFrame(tick);
      }
    };

    const stopLoop = () => {
      cancelAnimationFrame(rafId);
      rafId = 0;
      lastFrameTime = 0;
      setRunningAttr(false);
    };

    const reveal = () => {
      if (isRevealed || !isBuilt) return;
      isRevealed = true;
      elapsed = 0;
      canvas.style.transition = "opacity 360ms ease-out";
      canvas.style.opacity = "1";
      markEl.style.transition = "opacity 520ms ease-out";
      markEl.style.opacity = "0";
      startLoop();
    };

    const onPointerMove = (evt) => {
      const pt = (evt.touches && evt.touches[0]) || evt;
      if (pt.clientX != null) {
        pointer.cx = pt.clientX;
        pointer.cy = pt.clientY;
        pointer.on = true;
        startLoop();
      }
    };

    const onPointerDown = (evt) => {
      onPointerMove(evt);
      if (!isRevealed || !canvas) return;
      const pt = (evt.touches && evt.touches[0]) || evt;
      const rect = canvas.getBoundingClientRect();
      const x = pt.clientX - rect.left;
      const y = pt.clientY - rect.top;
      if (x < -40 || x > rect.width + 40 || y < -40 || y > rect.height + 40) return;
      if (shockwaves.length > 2) shockwaves.shift();
      shockwaves.push({ x, y, r: 0, age: 0, power: 1 });
      startLoop();
    };

    const onPointerLeave = (evt) => {
      if (!(evt.type === "pointerleave" && evt.pointerType === "touch")) {
        pointer.on = false;
      }
    };

    const onTouchEnd = () => {
      pointer.on = false;
    };

    let listenersAttached = false;
    const toggleListeners = (attach) => {
      if (attach === listenersAttached) return;
      listenersAttached = attach;
      const method = attach ? "addEventListener" : "removeEventListener";
      const opts = { passive: true };
      eventTarget[method]("pointermove", onPointerMove, opts);
      eventTarget[method]("pointerdown", onPointerDown, opts);
      eventTarget[method]("pointerleave", onPointerLeave, opts);
      eventTarget[method]("touchmove", onPointerMove, opts);
      eventTarget[method]("touchend", onTouchEnd, opts);
      eventTarget[method]("touchcancel", onTouchEnd, opts);
    };

    const resizeObserver = new ResizeObserver(() => {
      if (motionEnabled) {
        rebuild();
        startLoop();
      }
    });

    const intersectionObserver = new IntersectionObserver(
      ([entry]) => {
        isIntersecting = entry.isIntersecting;
        if (isIntersecting && entry.intersectionRatio >= 0.3) {
          reveal();
        }
        if (isIntersecting) startLoop();
        else stopLoop();
      },
      { threshold: [0, 0.3, 0.6] }
    );

    const onVisibilityChange = () => {
      if (document.hidden) stopLoop();
      else startLoop();
    };

    const init = async () => {
      try {
        paths = await loadWordmarkPaths(svgSrc);
        if (isDestroyed || !motionEnabled) return;
        if (!ensureCanvas()) throw new Error("no canvas");
        rebuild();
        if (!isBuilt) throw new Error("signature not built");
        resizeObserver.observe(container);
        intersectionObserver.observe(container);
        toggleListeners(true);
      } catch {
        fallbackStatic();
      }
    };

    const checkMotionAndTheme = () => {
      resolvePalette();
      const allowed = isMotionAllowed();
      if (allowed !== motionEnabled) {
        motionEnabled = allowed;
        if (motionEnabled) {
          init();
        } else {
          stopLoop();
          toggleListeners(false);
          resizeObserver.disconnect();
          intersectionObserver.disconnect();
          isRevealed = false;
          fallbackStatic();
        }
      } else if (motionEnabled && isBuilt) {
        renderFrame(elapsed);
      }
    };

    const mutationObserver = new MutationObserver(checkMotionAndTheme);
    mutationObserver.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ["data-motion", "data-theme", "data-bs-theme"],
    });

    const mql = prefersReducedMotion();
    if (mql && mql.addEventListener) mql.addEventListener("change", checkMotionAndTheme);
    document.addEventListener("visibilitychange", onVisibilityChange);
    container.dataset.signature = "static";
    checkMotionAndTheme();

    return () => {
      isDestroyed = true;
      motionEnabled = false;
      stopLoop();
      toggleListeners(false);
      resizeObserver.disconnect();
      intersectionObserver.disconnect();
      mutationObserver.disconnect();
      if (mql && mql.removeEventListener) mql.removeEventListener("change", checkMotionAndTheme);
      document.removeEventListener("visibilitychange", onVisibilityChange);
      fallbackStatic();
    };
  };

  document.addEventListener("DOMContentLoaded", function () {
    document.querySelectorAll(".krabbe-signature").forEach(function (el) {
      window.mountSignature(el);
    });
  });

})();
