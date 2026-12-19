/* Data Lab interface helpers. Nothing here changes the data or the search. It sits on top of the diagram and reads the
   same view state (window.__sxCtl, set by datalab_search.js) so it can show what is on, undo, reset and tidy the controls.
   Nothing is fetched and nothing leaves the page. Remembered settings stay in this browser (localStorage). */
(function () {
  "use strict";
  var doc = document, initialHash = location.hash || "", prefApplied = false, restoring = false, rt = 0;
  var KEEP = ["hide", "noSrc", "msel", "focus", "minw", "days", "mode", "strong", "clus", "thin", "hlnew", "docOnly", "lbl", "an"];
  var stack = [], pos = -1, stackQ = null, tab = "ins", hov = null;
  function $(i) { return doc.getElementById(i); }
  function H(s) { return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]; }); }
  function ls(k, v) { try { if (v === undefined) return JSON.parse(localStorage.getItem(k)); localStorage.setItem(k, JSON.stringify(v)); } catch (e) { } return null; }
  function ctl() { return window.__sxCtl || null; }
  function clone(x) { return x === undefined ? undefined : JSON.parse(JSON.stringify(x)); }
  function snap(c) { var o = {}; KEEP.forEach(function (k) { if (c.ui[k] !== undefined) o[k] = clone(c.ui[k]); }); o.depth = c.depth; return o; }
  function click(id) { var e = $(id); if (e) e.click(); return !!e; }
  function setDepth(c, d) { var b = c.host.querySelector('.sx-depth button[data-d="' + d + '"]'); if (b) b.click(); else c.re(); }

  /* ---------- undo / redo ---------- */
  function record(c) {
    var s = snap(c), key = JSON.stringify(s);
    if (stackQ !== c.q) { stack = []; pos = -1; stackQ = c.q; }
    if (restoring) { restoring = false; if (pos >= 0) stack[pos] = { k: key, s: s }; return; }
    if (pos >= 0 && stack[pos].k === key) return;
    stack = stack.slice(0, pos + 1); stack.push({ k: key, s: s }); if (stack.length > 60) stack.shift(); pos = stack.length - 1;
  }
  function apply(c, s) {
    restoring = true; clearTimeout(rt); rt = setTimeout(function () { restoring = false; }, 4000);
    KEEP.forEach(function (k) { if (s[k] !== undefined) c.ui[k] = clone(s[k]); });
    if (s.depth && s.depth !== c.depth) setDepth(c, s.depth); else c.re();
  }
  function undo() { var c = ctl(); if (!c || pos <= 0) return; pos--; apply(c, stack[pos].s); }
  function redo() { var c = ctl(); if (!c || pos >= stack.length - 1) return; pos++; apply(c, stack[pos].s); }
  function reset() {
    var c = ctl(); if (!c) return;
    var u = c.ui, d = c.defUI(), keep = { pins: u.pins, more: u.more };
    Object.keys(u).forEach(function (k) { if (k !== "_tlt") delete u[k]; });
    Object.keys(d).forEach(function (k) { u[k] = d[k]; }); u.pins = keep.pins || {}; u.more = keep.more;
    if (c.depth !== 2) setDepth(c, 2); else c.re();
  }

  /* ---------- the "what is on" strip, selection bar, overlay and export menus ---------- */
  function chips(c) {
    var u = c.ui, out = [], T = c.TYPES || {}, n = u.msel ? Object.keys(u.msel).length : 0;
    function add(label, fn) { out.push({ label: label, fn: fn }); }
    if (c.depth !== 2) add("Depth " + c.depth, function () { setDepth(c, 2); });
    if (u.days) add("Last " + u.days + " days", function () { u.days = 0; c.re(); });
    if (u.docOnly) add("Documented links only", function () { u.docOnly = 0; c.re(); });
    if (u.strong) add("Tested links only", function () { u.strong = 0; c.re(); });
    if (u.minw > 1) add("At least " + u.minw + " items per link", function () { u.minw = 1; c.re(); });
    var hid = Object.keys(u.hide || {}).filter(function (k) { return u.hide[k] && k !== "st"; });
    if (hid.length) add("Hiding " + hid.map(function (k) { return (T[k] && T[k].n || k).replace(/ \(.*/, ""); }).slice(0, 3).join(", ") + (hid.length > 3 ? " +" + (hid.length - 3) : ""), function () { u.hide = { st: 1 }; c.re(); });
    if (u.noSrc === 0) add("Data sources shown", function () { u.noSrc = 1; c.re(); });
    if (u.mode === "multi") add("Select several is on", function () { u.mode = ""; c.re(); });
    if (u.mode === "path") add("Finding a path", function () { u.mode = ""; u.pa = null; u.pb = null; c.re(); });
    if (u.clus) add("Colour by cluster", function () { u.clus = 0; c.re(); });
    if (u.thin) add("Thin evidence marked", function () { u.thin = 0; c.re(); });
    if (u.hlnew) add("New items highlighted", function () { u.hlnew = 0; c.re(); });
    if (n) add(n + " selected", function () { u.msel = {}; u.focus = 0; c.re(); });
    if (u.focus && n) add("Showing only the selected", function () { u.focus = 0; c.re(); });
    return out;
  }
  function stripHtml(c) {
    var cs = chips(c), n = c.ui.msel ? Object.keys(c.ui.msel).length : 0, h = '<div class="sx-sr1"><span class="sx-m">' + (cs.length ? "On now:" : "Default view") + "</span>";
    cs.forEach(function (x, i) { h += '<button type="button" class="sx-pill" data-ci="' + i + '" aria-label="Turn off: ' + H(x.label) + '">' + H(x.label) + ' <span aria-hidden="true">✕</span></button>'; });
    h += '<span class="sx-sp"></span><button type="button" class="sx-chip" id="sx-undo"' + (pos > 0 ? "" : " disabled") + ' title="Go back one change (Ctrl+Z)">↶ Back</button><button type="button" class="sx-chip" id="sx-redo"' + (pos < stack.length - 1 ? "" : " disabled") + ' title="Redo (Ctrl+Shift+Z)">↷ Forward</button><button type="button" class="sx-chip" id="sx-reset" title="Put zoom, filters, selection and depth back to how a new search starts">Reset view</button><button type="button" class="sx-chip" id="sx-keysb" aria-label="Keyboard shortcuts" title="Keyboard shortcuts (?)">?</button></div>';
    if (n) {
      h += '<div class="sx-sr2" id="sx-selbar" role="group" aria-label="Actions for the selected items"><b>' + n + " selected</b>" +
        '<button type="button" class="sx-chip" data-px="sx-s-focus">' + (c.ui.focus ? "Show everything" : "Show only these") + '</button>' +
        '<button type="button" class="sx-chip" data-px="sx-s-def">Define</button><button type="button" class="sx-chip" data-px="sx-s-time">Timeline</button>' +
        '<button type="button" class="sx-chip" data-px="sx-s-why">How are they linked?</button><button type="button" class="sx-chip" data-px="sx-s-clear">Clear</button><span id="sx-conv" class="sx-m" style="flex-basis:100%"></span></div>';
    }
    return h;
  }
  function decorate(c) {
    var main = c.host.querySelector(".sx-main"); if (!main) return;
    var old = $("sx-strip"); if (old) old.remove();
    var s = doc.createElement("div"); s.id = "sx-strip"; s.className = "sx-strip"; s.innerHTML = stripHtml(c);
    main.insertBefore(s, main.firstChild);
    var cs = chips(c);
    [].forEach.call(s.querySelectorAll("[data-ci]"), function (b) { b.onclick = function () { cs[+b.getAttribute("data-ci")].fn(); }; });
    [].forEach.call(s.querySelectorAll("[data-px]"), function (b) { b.onclick = function () { var id = b.getAttribute("data-px"); if (!click(id) && id === "sx-s-clear") { c.ui.msel = {}; c.ui.focus = 0; c.re(); } }; });
    convFor(c);
    $("sx-undo").onclick = undo; $("sx-redo").onclick = redo; $("sx-reset").onclick = reset; $("sx-keysb").onclick = toggleKeys;

    /* one overlay menu in place of three separate switches */
    var cl = $("sx-clus");
    if (cl && !$("sx-ovl")) {
      var w = doc.createElement("label"); w.className = "sx-m"; w.id = "sx-ovlw";
      var cur = c.ui.clus ? "clus" : c.ui.thin ? "thin" : c.ui.hlnew ? "new" : "";
      w.innerHTML = 'Overlay <select id="sx-ovl" class="sx-in" aria-label="Overlay on the diagram"><option value="">None</option><option value="clus">Colour by cluster</option><option value="thin">Mark thin evidence</option><option value="new">Highlight what is new</option></select>';
      cl.parentNode.insertBefore(w, cl); $("sx-ovl").value = cur;
      $("sx-ovl").onchange = function () { var v = this.value; c.ui.clus = v === "clus" ? 1 : 0; c.ui.thin = v === "thin" ? 1 : 0; c.ui.hlnew = v === "new" ? 1 : 0; c.re(); };
    }
    /* one export menu */
    var dp = $("sx-dpng");
    if (dp && !$("sx-exp")) {
      var e = doc.createElement("label"); e.className = "sx-m"; e.id = "sx-expw";
      e.innerHTML = '<select id="sx-exp" class="sx-in" aria-label="Export this view"><option value="">Export…</option><option value="sx-dpng">Image (PNG)</option><option value="sx-dcsv">Table (CSV)</option><option value="sx-djson">Data (JSON)</option><option value="sx-dstix">STIX 2.1 bundle</option></select>';
      dp.parentNode.insertBefore(e, dp);
      $("sx-exp").onchange = function () { var v = this.value; this.value = ""; if (v) click(v); };
    }
    tips(); tabs(c); table(c); remember(c);
  }

  /* ---------- plain-language tooltips for terse buttons ---------- */
  var TIPS = {
    "sx-analyze": "Open network analysis for the items shown", "sx-brief": "Write a briefing from the items shown. Each claim carries a numbered source",
    "sx-pathb": "Click two items to see the shortest chain of links between them", "sx-s-focus": "Show only the selected items and your search",
    "sx-s-clear": "Unselect everything", "sx-s-def": "Show what each selected item is", "sx-s-time": "Order the evidence for the selected items by date",
    "sx-s-why": "Explain how the selected items are connected", "sx-zr": "Fit the whole diagram in the window (F)", "sx-lbl": "Write the confidence and evidence on each link (L)"
  };
  function tips() { Object.keys(TIPS).forEach(function (id) { var e = $(id); if (e && !e.getAttribute("title")) e.setAttribute("title", TIPS[id]); }); }

  /* ---------- tabs: one lower panel at a time ---------- */
  var TABS = [["ins", "Insights"], ["brief", "Briefing"], ["cases", "Cases"], ["list", "List"]];
  function tabs(c) {
    var o = $("sx-tabs"); if (o) o.remove();
    var wb = c.host.querySelector(".sx-wb"); if (!wb) return;
    var t = doc.createElement("div"); t.id = "sx-tabs"; t.setAttribute("role", "tablist"); t.setAttribute("aria-label", "More about these results");
    t.innerHTML = TABS.map(function (x) { return '<button type="button" role="tab" class="sx-chip" data-tb="' + x[0] + '" aria-selected="' + (tab === x[0]) + '">' + x[1] + "</button>"; }).join("");
    wb.parentNode.insertBefore(t, wb.nextSibling);
    [].forEach.call(t.querySelectorAll("[data-tb]"), function (b) { b.onclick = function () { setTab(b.getAttribute("data-tb")); }; });
    var rl = c.host.querySelector("details.sx-lst"); if (rl) rl.classList.add("sx-relist");
    doc.body.classList.add("sxtabs"); doc.body.setAttribute("data-sxtab", tab);
  }
  function setTab(x) {
    tab = x; ls("argos.dl.tab", x); doc.body.setAttribute("data-sxtab", x);
    [].forEach.call(doc.querySelectorAll("#sx-tabs [data-tb]"), function (b) { b.setAttribute("aria-selected", String(b.getAttribute("data-tb") === x)); });
  }

  /* ---------- the same items as a sortable table ---------- */
  var sortK = "n", sortD = -1;
  function table(c) {
    var o = $("sx-tbl"); if (o) o.remove();
    var wb = c.host.querySelector(".sx-wb"), deg = {};
    if (!wb) return;
    c.G.edges.forEach(function (e) { deg[e.a] = (deg[e.a] || 0) + 1; deg[e.b] = (deg[e.b] || 0) + 1; });
    var T = c.TYPES, shown = {}; [].forEach.call(c.host.querySelectorAll(".sx-n"), function (g) { shown[g.getAttribute("data-k")] = 1; });
    var rows = c.N.filter(function (n) { return shown[n.k] && n.t !== "hub" && n.t !== "it" && n.t !== "q"; }).map(function (n) {
      var last = ""; (n.rec || []).forEach(function (r) { if (r && r.d && String(r.d) > last) last = String(r.d); });
      return { k: n.k, l: n.l, t: (T[n.t] && T[n.t].n || n.t).replace(/ \(.*/, ""), n: n.n || 0, d: deg[n.k] || 0, last: last.slice(0, 10) };
    });
    var key = { l: "l", t: "t", d: "d", n: "n", last: "last" }[sortK];
    rows.sort(function (a, b) { var x = a[key], y = b[key]; return (x > y ? 1 : x < y ? -1 : 0) * sortD; });
    var cols = [["l", "Name"], ["t", "Type"], ["d", "Links"], ["n", "Named in"], ["last", "Latest"]];
    var d = doc.createElement("div"); d.id = "sx-tbl"; d.className = "sx-tbl";
    d.innerHTML = '<p class="sx-m">' + rows.length + " items in this view. Click a column to sort, a name to open its evidence.</p><div class=\"sx-tw\"><table><thead><tr>" +
      cols.map(function (x) { return '<th scope="col" aria-sort="' + (sortK === x[0] ? (sortD > 0 ? "ascending" : "descending") : "none") + '"><button type="button" data-so="' + x[0] + '">' + x[1] + (sortK === x[0] ? (sortD > 0 ? " ▲" : " ▼") : "") + "</button></th>"; }).join("") +
      "</tr></thead><tbody>" + rows.slice(0, 250).map(function (r) { return '<tr><td><button type="button" class="sx-lk" data-go="' + H(r.k) + '">' + H(r.l) + "</button></td><td>" + H(r.t) + "</td><td>" + r.d + "</td><td>" + r.n + "</td><td>" + H(r.last) + "</td></tr>"; }).join("") + "</tbody></table></div>" + (rows.length > 250 ? '<p class="sx-m">First 250 shown.</p>' : "");
    var rl = c.host.querySelector("details.sx-relist"); if (rl && rl.parentNode) rl.parentNode.insertBefore(d, rl); else wb.parentNode.appendChild(d);
    [].forEach.call(d.querySelectorAll("[data-so]"), function (b) { b.onclick = function () { var k = b.getAttribute("data-so"); if (sortK === k) sortD = -sortD; else { sortK = k; sortD = (k === "l" || k === "t") ? 1 : -1; } table(c); }; });
    [].forEach.call(d.querySelectorAll("[data-go]"), function (b) { b.onclick = function () { var g = [].filter.call(c.host.querySelectorAll(".sx-n"), function (x) { return x.getAttribute("data-k") === b.getAttribute("data-go"); })[0]; if (g) { g.dispatchEvent(new MouseEvent("click", { bubbles: true })); var s = $("sx-svg"); if (s && s.scrollIntoView) s.scrollIntoView({ block: "nearest" }); } }; });
  }

  /* ---------- converging signals for the selection ---------- */
  var CONV = null, convLoading = false;
  function convFor(c) {
    var box = $("sx-conv"); if (!box) return;
    if (!CONV) {
      if (!convLoading) { convLoading = true; fetch("convergence.json").then(function (r) { return r.ok ? r.json() : null; }).then(function (j) { CONV = (j && j.signals) || []; var cc = ctl(); if (cc && $("sx-conv")) convFor(cc); }).catch(function () { CONV = []; }); }
      return;
    }
    var labs = Object.keys(c.ui.msel || {}).map(function (k) { var n = c.byk[k]; return n && n.l ? String(n.l).toLowerCase() : ""; }).filter(Boolean);
    if (!labs.length) return;
    var hits = CONV.filter(function (s) {
      var vals = []; (function w(o) { if (o == null) return; if (typeof o === "object") Object.keys(o).forEach(function (k) { w(o[k]); }); else vals.push(String(o).toLowerCase()); })(s.subject);
      return labs.some(function (l) { return vals.indexOf(l) >= 0; });
    }).sort(function (a, b) { return b.score - a.score; }).slice(0, 3);
    if (!hits.length) return;
    box.innerHTML = "Converging signals: " + hits.map(function (s) { return "<b>" + H(s.title) + "</b> (score " + Math.round(s.score) + ")"; }).join("; ") + ' <a href="#" id="sx-conv-go">See all signals</a>';
    var go = $("sx-conv-go"); if (go) go.onclick = function (e) { e.preventDefault(); if (window.dlTab) window.dlTab("corr"); };
  }

  /* ---------- hover card ---------- */
  function place(e) { if (!hov) return; var x = Math.min(e.clientX + 14, innerWidth - 260), y = Math.min(e.clientY + 16, innerHeight - 90); hov.style.left = Math.max(6, x) + "px"; hov.style.top = Math.max(6, y) + "px"; }
  function showHov(e) {
    var c = ctl(), g = e.target.closest && e.target.closest(".sx-n"); if (!c || !g) return;
    var n = c.byk[g.getAttribute("data-k")]; if (!n) return;
    var T = c.TYPES[n.t] || c.TYPES.q, deg = 0, last = "";
    c.G.edges.forEach(function (x) { if (x.a === n.k || x.b === n.k) deg++; });
    (n.rec || []).forEach(function (r) { if (r && r.d && String(r.d) > last) last = String(r.d); });
    if (!hov) { hov = doc.createElement("div"); hov.id = "sx-hov"; hov.setAttribute("role", "status"); doc.body.appendChild(hov); }
    hov.innerHTML = "<b>" + H(n.l) + "</b><span>" + H((T.n || "").replace(/ \(.*/, "")) + "</span><span>" + deg + " link" + (deg === 1 ? "" : "s") + ", named in " + (n.n || 0) + " item" + (n.n === 1 ? "" : "s") + (last ? ", latest " + H(last.slice(0, 10)) : "") + "</span>";
    hov.style.display = "block"; place(e);
  }
  function hideHov() { if (hov) hov.style.display = "none"; }
  doc.addEventListener("mouseover", function (e) { if (e.target.closest && e.target.closest("#sx-svg .sx-n")) showHov(e); else hideHov(); });
  doc.addEventListener("mousemove", function (e) { if (hov && hov.style.display === "block") place(e); });
  doc.addEventListener("scroll", hideHov, true);

  /* ---------- keyboard shortcuts ---------- */
  var KEYS = [["Q", "Focus the search box"], ["/", "Jump to a page (site-wide)"], ["F", "Fit the diagram in the window"], ["S", "Select several (click circles to add)"], ["L", "Show or hide link labels"], ["Esc", "Unselect everything"], ["Ctrl+Z", "Back one change"], ["Ctrl+Shift+Z", "Forward one change"], ["?", "Show or hide this list"]];
  function toggleKeys() {
    var o = $("sx-keys"); if (o) { o.remove(); return; }
    o = doc.createElement("div"); o.id = "sx-keys"; o.setAttribute("role", "dialog"); o.setAttribute("aria-label", "Keyboard shortcuts");
    o.innerHTML = '<div class="sx-kh"><b>Keyboard shortcuts</b><button type="button" class="sx-chip" id="sx-keysx" aria-label="Close">✕</button></div><dl>' + KEYS.map(function (k) { return "<dt><kbd>" + H(k[0]) + "</kbd></dt><dd>" + H(k[1]) + "</dd>"; }).join("") + "</dl>";
    doc.body.appendChild(o); $("sx-keysx").onclick = function () { o.remove(); }; $("sx-keysx").focus();
  }
  function typing(t) { return t && (/^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName) || t.isContentEditable); }
  doc.addEventListener("keydown", function (e) {
    if (e.defaultPrevented) return;
    var mod = e.ctrlKey || e.metaKey, k = e.key, c = ctl();
    if (typing(e.target)) return;
    if (mod && (k === "z" || k === "Z")) { if (!c) return; e.preventDefault(); if (e.shiftKey) redo(); else undo(); return; }
    if (mod && (k === "y" || k === "Y")) { if (!c) return; e.preventDefault(); redo(); return; }
    if (mod || e.altKey) return;
    /* "/" already jumps to a page on every Argos page, so the search box here uses Q */
    if (k === "q" || k === "Q") { var q = $("sx-q"); if (q) { e.preventDefault(); q.focus(); if (q.select) q.select(); } return; }
    if (k === "?") { e.preventDefault(); toggleKeys(); return; }
    if (k === "Escape") { var kb = $("sx-keys"); if (kb) { kb.remove(); return; } if (c && ((c.ui.msel && Object.keys(c.ui.msel).length) || c.ui.focus)) { c.ui.msel = {}; c.ui.focus = 0; c.re(); } return; }
    if (!c) return;
    if (k === "f" || k === "F") click("sx-zr"); else if (k === "s" || k === "S") click("sx-multib"); else if (k === "l" || k === "L") click("sx-lbl");
  });

  /* ---------- first-run helpers under the search box ---------- */
  var EX = ["LockBit last:30d", "actor:APT28 AND country:Ukraine", "ransomware NOT lockbit", "cve:CVE-2024-3400"];
  function emptyState() {
    var ch = doc.querySelector(".sx-chips"); if (!ch || $("sx-ex2")) return;
    var o = doc.createElement("div"); o.id = "sx-ex2"; o.className = "sx-chips";
    var last = ls("argos.dl.last"), h = '<span class="sx-m">Query examples:</span>' + EX.map(function (x) { return '<button class="sx-ex" type="button" data-sq="' + H(x) + '">' + H(x) + "</button>"; }).join("");
    if (last && last.q && last.h) h += '<button class="sx-ex" type="button" id="sx-reopen" title="Open your last search with its filters">Reopen: ' + H(String(last.q).slice(0, 30)) + "</button>";
    o.innerHTML = h; ch.parentNode.insertBefore(o, ch.nextSibling);
    [].forEach.call(o.querySelectorAll("[data-sq]"), function (b) { b.onclick = function () { var q = $("sx-q"), f = $("sx-f"); if (!q || !f) return; q.value = b.getAttribute("data-sq"); f.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true })); }; });
    var r = $("sx-reopen"); if (r) r.onclick = function () { location.hash = last.h; location.reload(); };
  }

  /* ---------- how long the link check has been running ---------- */
  setInterval(function () { var e = $("sx-cst"); if (!e) return; if (!e._t0) e._t0 = Date.now(); e.textContent = "Links are still being checked against the rest of the data (" + Math.round((Date.now() - e._t0) / 1000) + " s). The diagram is usable meanwhile."; }, 1000);

  /* ---------- on every redraw ---------- */
  function remember(c) {
    ls("argos.dl.last", { q: c.q, h: location.hash, t: Date.now() });
    ls("argos.dl.pref", { hide: c.ui.hide, noSrc: c.ui.noSrc, minw: c.ui.minw, days: c.ui.days, strong: c.ui.strong, docOnly: c.ui.docOnly, depth: c.depth });
  }
  function onDrawn() {
    var c = ctl(); if (!c || !c.host || !c.host.isConnected) return;
    if (!prefApplied) {
      prefApplied = true;
      var p = ls("argos.dl.pref");
      if (p && !/(^|[#&])q=/.test(initialHash)) {
        var u = c.ui, ch = false;
        ["hide", "noSrc", "minw", "days", "strong", "docOnly"].forEach(function (k) { if (p[k] !== undefined && JSON.stringify(u[k]) !== JSON.stringify(p[k])) { u[k] = clone(p[k]); ch = true; } });
        if (p.depth && p.depth !== c.depth) ch = true;
        if (ch) { record(c); restoring = true; if (p.depth && p.depth !== c.depth) setDepth(c, p.depth); else c.re(); return; }
      }
    }
    record(c); decorate(c);
    var ex = $("sx-ex2"); if (ex) ex.style.display = "none";
  }
  doc.addEventListener("sx:drawn", onDrawn);
  /* selecting or unselecting a point does not redraw the diagram, so refresh the strip and the selection bar here */
  doc.addEventListener("sx:sel", function () {
    var c = ctl(); if (!c || !c.host || !c.host.isConnected || !$("sx-strip")) return;
    record(c); decorate(c);
  });
  doc.addEventListener("click", function (e) { var b = e.target.closest && e.target.closest("#sx-brief"); if (b) setTab("brief"); });
  tab = ls("argos.dl.tab") || "ins"; if (!TABS.some(function (x) { return x[0] === tab; })) tab = "ins";

  var css = doc.createElement("style"); css.id = "sx-uxcss";
  css.textContent = ".sx-strip{margin:0 0 8px}.sx-sr1{display:flex;flex-wrap:wrap;gap:6px;align-items:center}.sx-pill{font:600 12.5px var(--font);border:0;border-radius:99px;padding:4px 10px;min-height:28px;cursor:pointer;background:var(--fill,rgba(120,120,128,.18));color:inherit}.sx-pill:hover,.sx-pill:focus-visible{outline:2px solid var(--a-teal,#5CE1FF)}"
    + ".sx-sr2{display:flex;flex-wrap:wrap;gap:6px;align-items:center;margin:8px 0 0;padding:8px 10px;border-radius:12px;border:1px solid var(--a-line,rgba(120,120,128,.35));background:var(--card,rgba(120,120,128,.12));position:sticky;top:60px;z-index:6}"
    + "#sx-undo[disabled],#sx-redo[disabled]{opacity:.4;cursor:default}#sx-mt #sx-clus,#sx-mt #sx-thin,#sx-mt #sx-dpng,#sx-mt #sx-dcsv,#sx-mt #sx-djson,#sx-mt #sx-dstix,#sx-mt #sx-savei{display:none}"
    + "#sx-tabs{display:flex;flex-wrap:wrap;gap:6px;margin:12px 0 6px}#sx-tabs [aria-selected=true]{background:var(--a-teal,#5CE1FF);color:#04121a;font-weight:700}"
    + 'body.sxtabs:not([data-sxtab="ins"]) #sx-sug,body.sxtabs:not([data-sxtab="ins"]) #sx-emg,body.sxtabs:not([data-sxtab="ins"]) #sx-ins,body.sxtabs:not([data-sxtab="brief"]) #sx-brief-o,body.sxtabs:not([data-sxtab="cases"]) #sx-wl,body.sxtabs:not([data-sxtab="cases"]) #sx-inv,body.sxtabs:not([data-sxtab="cases"]) #sx-cases,body.sxtabs:not([data-sxtab="list"]) #sx-tbl,body.sxtabs:not([data-sxtab="list"]) details.sx-relist{display:none}'
    + ".sx-tw{overflow:auto;max-height:420px;border:1px solid var(--a-line,rgba(120,120,128,.35));border-radius:10px}.sx-tbl table{border-collapse:collapse;width:100%;font-size:13px}.sx-tbl th,.sx-tbl td{text-align:left;padding:6px 10px;border-bottom:1px solid var(--a-line,rgba(120,120,128,.25))}.sx-tbl th{position:sticky;top:0;background:var(--bg,#111)}.sx-tbl th button,.sx-lk{font:inherit;font-weight:600;border:0;background:none;color:inherit;cursor:pointer;padding:2px 0;text-align:left}.sx-lk{text-decoration:underline;text-decoration-color:rgba(120,120,128,.6)}"
    + "#sx-hov{position:fixed;z-index:60;display:none;max-width:250px;padding:8px 10px;border-radius:10px;font-size:12.5px;line-height:1.35;pointer-events:none;background:var(--bg,#111);color:var(--fg,#eee);border:1px solid var(--a-line,rgba(120,120,128,.5));box-shadow:0 6px 24px rgba(0,0,0,.35)}#sx-hov b,#sx-hov span{display:block}#sx-hov span{opacity:.8}"
    + "#sx-keys{position:fixed;z-index:70;right:16px;bottom:16px;width:min(340px,calc(100vw - 32px));padding:12px 14px;border-radius:14px;background:var(--bg,#111);color:var(--fg,#eee);border:1px solid var(--a-line,rgba(120,120,128,.5));box-shadow:0 10px 40px rgba(0,0,0,.45)}#sx-keys .sx-kh{display:flex;justify-content:space-between;align-items:center;margin-bottom:6px}#sx-keys dl{display:grid;grid-template-columns:auto 1fr;gap:6px 12px;margin:0;font-size:13px}#sx-keys dd{margin:0}#sx-keys kbd{font:600 12px ui-monospace,monospace;padding:2px 6px;border-radius:6px;background:rgba(120,120,128,.3)}"
    + "@media(max-width:700px){#sx-strip button,#sx-tabs button,.sx-tb button,.sx-tb .sx-chip,.sx-sr2 button{min-height:44px}.sx-sr2{position:fixed;left:8px;right:8px;bottom:8px;top:auto;z-index:50;box-shadow:0 6px 24px rgba(0,0,0,.4)}.sx-sr2 b{width:100%}#sx-keys{left:8px;right:8px;bottom:8px;width:auto}}";
  doc.head.appendChild(css);
  if (doc.readyState === "loading") doc.addEventListener("DOMContentLoaded", emptyState); else emptyState();
  window.ArgosUX = { undo: undo, redo: redo, reset: reset, setTab: setTab, _stack: function () { return { n: stack.length, pos: pos }; } };
})();
