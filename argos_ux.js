/* Argos Sentinel: site-wide touches that use what the reader has told this browser.
   1. Watchlist everywhere: vendors, places and groups saved on the Daily brief (localStorage "argos_watch")
      are marked wherever they appear, with a "Watching" label (not colour alone). On the Map, watched countries get a dashed outline.
   2. Changed since your last visit: headline numbers that moved get a short "up 3 since your last visit" note and one soft pulse.
   3. Hover previews: links to a CVE, threat actor, group, country or story show a small card from the site catalog.
   4. Loading placeholders: empty panels show a quiet placeholder until their data arrives.
   Nothing leaves the browser. Animations are off when the reader asks for reduced motion. */
(function () {
  if (window.__argosUX) return; window.__argosUX = 1;
  var page = (location.pathname.match(/([^\/]+)\.html$/) || [, "index"])[1];
  if (/^(pulse|index)$/.test(page)) return;
  var LS = {}; try { LS = window.localStorage; } catch (e) { LS = null; }
  function get(k, d) { try { var v = LS && LS.getItem(k); return v ? JSON.parse(v) : d; } catch (e) { return d; } }
  function put(k, v) { try { LS && LS.setItem(k, JSON.stringify(v)); } catch (e) {} }
  function esc(s) { return String(s == null ? "" : s).replace(/[&<>"]/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]; }); }
  var reduce = window.matchMedia && matchMedia("(prefers-reduced-motion: reduce)").matches;

  var css = document.createElement("style"); css.id = "argos-ux";
  css.textContent =
    ".aw-hit{box-shadow:inset 2px 0 0 rgba(122,167,224,.55)!important}" +
    "tr.aw-hit>td:first-child{box-shadow:inset 3px 0 0 var(--a-iris,#7AA7E0)}tr.aw-hit{box-shadow:none!important}" +
    ".aw-tag{display:inline-block;margin:0 6px 0 0;color:var(--a-iris,#7AA7E0);font:400 12px/1 var(--a-sans,system-ui);vertical-align:1px;cursor:help}.aw-vh{position:absolute!important;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}" +
    "li.aw-hit{box-shadow:none!important}" +
    "path.aw-map{stroke:#fff!important;stroke-width:1.6px!important;stroke-dasharray:4 3!important;vector-effect:non-scaling-stroke}" +
    ".aw-chg{position:relative}.aw-d{display:block;margin-top:8px;font:600 12px/1.3 var(--a-sans,system-ui)!important;letter-spacing:0!important;text-transform:none!important;color:var(--a-ink-2,#BABAC0)!important;font-variant-numeric:tabular-nums}" +
    "@keyframes awp{0%{text-shadow:0 0 0 rgba(122,167,224,0)}35%{text-shadow:0 0 18px rgba(122,167,224,.85)}100%{text-shadow:0 0 0 rgba(122,167,224,0)}}" +
    ".aw-chg{animation:awp 1.6s var(--a-ease,ease-out) 2}" +
    "#aw-pv{position:fixed;z-index:150;max-width:360px;padding:12px 14px;border-radius:12px;background:#161618;border:1px solid rgba(255,255,255,.18);box-shadow:0 18px 50px rgba(0,0,0,.55);color:#f2f4f8;font:14px/1.45 var(--a-sans,system-ui);pointer-events:none;opacity:0;transform:translateY(4px);transition:opacity .14s,transform .14s}" +
    "#aw-pv.on{opacity:1;transform:none}#aw-pv .k{font:700 12px var(--a-sans,system-ui);letter-spacing:.1em;text-transform:uppercase;color:var(--a-iris,#7AA7E0);margin-bottom:4px}#aw-pv .s{margin-top:6px;color:var(--a-ink-2,#BABAC0);font-size:12.5px}" +
    "@keyframes aws{0%{background-position:100% 0}100%{background-position:0 0}}" +
    ".aw-skel{min-height:56px;border-radius:10px;background:linear-gradient(90deg,rgba(255,255,255,.03) 30%,rgba(255,255,255,.08) 50%,rgba(255,255,255,.03) 70%);background-size:300% 100%;animation:aws 1.4s linear infinite}" +
    "@media (prefers-reduced-motion:reduce){.aw-chg,.aw-skel{animation:none!important}#aw-pv{transition:none}}";
  (document.head || document.documentElement).appendChild(css);

  /* ---------- 1. watchlist ---------- */
  function terms() {
    var W = get("argos_watch", {}) || {};
    return [].concat(W.v || [], W.c || [], W.g || []).map(function (x) { return String(x).trim(); }).filter(function (x) { return x.length >= 2; });
  }
  function rx(T) { return T.length ? new RegExp("(^|[^A-Za-z0-9])(" + T.map(function (t) { return t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"); }).join("|") + ")(?=$|[^A-Za-z0-9])", "i") : null; }
  var SEL = "tbody tr,li:has(> a),li:has(> * > a),.row,.it,.cd,.item,a.sc,.st,.rw,.res,.hit,.cvr,#l > details";
  var busy = false;
  function markPage() {
    var main = document.querySelector("main"); if (!main) return;
    busy = true;
    [].forEach.call(main.querySelectorAll(".aw-tag"), function (t) { t.remove(); });
    [].forEach.call(main.querySelectorAll(".aw-hit"), function (e) { e.classList.remove("aw-hit"); });
    var T = terms(), R = rx(T);
    if (R) {
      var c = main.querySelectorAll(SEL), hits = [];
      for (var i = 0; i < c.length && i < 8000; i++) {
        var e = c[i]; if (e.closest("form,#wlc,#em,.anav,header,nav,.pro-hero,.sd-head,.sd-bluf,.sd-box,.ax-pan")) continue;
        var tx = e.textContent; if (tx.length > 1500) continue;
        var m = tx.match(R); if (m) hits.push([e, m[2]]);
      }
      hits.filter(function (h) { return !hits.some(function (o) { return o[0] !== h[0] && h[0].contains(o[0]); }); }).forEach(function (h) {
        var e = h[0], tag = document.createElement("span"); tag.className = "aw-tag"; tag.innerHTML = "\u2605<span class=\"aw-vh\"> On your watchlist</span>"; tag.setAttribute("role","img"); tag.setAttribute("aria-label","On your watchlist");
        tag.title = "On your watchlist: " + h[1];
        e.classList.add("aw-hit");
        var tgt = e.tagName === "TR" ? e.querySelector("td,th") : e; if (tgt) tgt.insertBefore(tag, tgt.firstChild);
      });
    }
    setTimeout(function () { busy = false; }, 0);
  }
  function markMap() {
    var g = document.getElementById("gOcean"), s = g && g.closest("svg"); if (!s) return;
    var T = terms().map(function (t) { return t.toLowerCase(); });
    [].forEach.call(s.querySelectorAll("path > title"), function (ti) {
      var n = ti.textContent.split(":")[0].trim().toLowerCase(); ti.parentNode.classList.toggle("aw-map", T.indexOf(n) > -1);
    });
  }


  /* ---------- charts never stretch past a readable size ----------
     Charts are drawn on a fixed canvas (e.g. 800x260) and scaled to the column. On wide screens that made axis
     labels 30px+ tall. Any wide, short chart is capped at 1200px (and never more than 1.6x its drawn width). */
  function capCharts() {
    var main = document.querySelector("main"); if (!main) return;
    [].forEach.call(main.querySelectorAll("svg[viewBox]"), function (g) {
      if (g.dataset.awCap || g.closest(".pro-hero,.anav,header,#aw-pv")) return;
      var vb = (g.getAttribute("viewBox") || "").split(/[\s,]+/).map(Number); if (vb.length !== 4) return;
      var w = vb[2], h = vb[3]; if (!(w >= 400 && w <= 1600 && h > 0 && w / h >= 1.8)) return;
      g.dataset.awCap = "1";
      var cap = Math.min(1200, Math.round(w * 1.6));
      g.style.maxWidth = cap + "px"; g.style.height = "auto";
      /* a box that only holds the chart shrinks with it */
      var p = g.parentElement; if (p && p !== main && p.children.length <= 3 && !p.matches("main,section.sx,.sd-main,.sd-rail,details,body")) { var cs = getComputedStyle(p), pad = (parseFloat(cs.paddingLeft) || 0) + (parseFloat(cs.paddingRight) || 0) + (parseFloat(cs.borderLeftWidth) || 0) + (parseFloat(cs.borderRightWidth) || 0); p.style.maxWidth = (cap + pad) + "px"; }
    });
  }
  /* ---------- 2. changed since your last visit ---------- */
  var NUM = /^[\s$€£]*[−+-]?\d[\d,.\s]*\s*(%|[KMBkmb]|bn)?\s*$/;
  function bigNumbers() {
    var main = document.querySelector("main"); if (!main) return [];
    var out = [], c = main.querySelectorAll(".n,.kp .n,.kpi b,.kpi .v,.stat b,.big,.num,b,strong,div,span");
    for (var i = 0; i < c.length && out.length < 40; i++) {
      var e = c[i]; if (e.children.length || e.closest(".aw-d,.aw-tag,table,#aw-pv")) continue;
      if (!e.closest(".kp,.kpi,.stat,.pro-hero") && !e.matches(".n,.big")) continue; /* headline number boxes only, never rows in a list */
      var t = e.textContent.trim(); if (!t || t.length > 14 || !NUM.test(t)) continue;
      var fs = parseFloat(getComputedStyle(e).fontSize); if (fs < 22) continue;
      var lab = ((e.parentElement && e.parentElement.textContent) || "").replace(t, "").replace(/\s+/g, " ").trim().slice(0, 48);
      out.push([e, lab || ("#" + out.length), parseFloat(t.replace(/[^\d.\-−]/g, "").replace("−", "-"))]);
    }
    return out;
  }
  function deltas() {
    var N = bigNumbers(); if (!N.length) return;
    var key = "argos_nums_" + page, sk = "argos_prev_" + page, now = Date.now();
    var prev; try { prev = JSON.parse(sessionStorage.getItem(sk) || "null"); } catch (e) { prev = null; }
    if (!prev) { prev = get(key, null); try { sessionStorage.setItem(sk, JSON.stringify(prev || {})); } catch (e) {} }
    var cur = {}; N.forEach(function (n) { if (!isNaN(n[2])) cur[n[1]] = n[2]; });
    put(key, { t: now, v: cur });
    if (!prev || !prev.v) return;
    N.forEach(function (n) {
      var e = n[0], was = prev.v[n[1]]; if (was == null || isNaN(n[2]) || was === n[2]) return;
      if ((e.nextElementSibling && e.nextElementSibling.classList.contains("aw-d")) || (e.closest(".kp,.kpi,.stat") && e.closest(".kp,.kpi,.stat").querySelector(".aw-d"))) return;
      var d = n[2] - was, abs = Math.abs(d), s = (abs % 1 ? abs.toFixed(1) : abs.toLocaleString());
      var note = document.createElement("span"); note.className = "aw-d";
      note.textContent = (d > 0 ? "\u25B2 up " : "\u25BC down ") + s + " since your last visit";
      e.classList.add("aw-chg");
      var box = e.closest(".kp,.kpi,.stat");   /* in a number box the note goes last, after the label and any sentence */
      if (box && box !== e) box.appendChild(note); else e.parentNode.insertBefore(note, e.nextSibling);
    });
  }

  /* ---------- 3. hover previews ---------- */
  var CAT = null, CATP = null, IDX = null;
  function catalog() {
    if (CATP) return CATP;
    CATP = fetch("site_search.json").then(function (r) { return r.ok ? r.json() : { rows: [] }; }).catch(function () { return { rows: [] }; }).then(function (j) {
      CAT = j.rows || []; IDX = {};
      CAT.forEach(function (r) { var k = String(r[1]).toLowerCase(); if (!IDX[k]) IDX[k] = r; if (r[3] && !IDX["u:" + r[3]]) IDX["u:" + r[3]] = r; });
      return CAT;
    });
    return CATP;
  }
  var KINDS = /^(Exploited CVE|Threat actor|Ransomware group|Malware family|Country|Threat story|Blog post)$/;
  function lookup(a) {
    if (!IDX) return null;
    var t = a.textContent.trim().toLowerCase(), h = a.getAttribute("href") || "", r = IDX[t];
    if (!r || !KINDS.test(r[0])) { var m = h.match(/[?&]q=([^&#]+)/); if (m) r = IDX[decodeURIComponent(m[1]).toLowerCase()]; }
    if ((!r || !KINDS.test(r[0])) && IDX["u:" + h]) r = IDX["u:" + h];
    return r && KINDS.test(r[0]) ? r : null;
  }
  var pv, tm;
  function showPv(a) {
    var r = lookup(a); if (!r) return;
    if (!pv) { pv = document.createElement("div"); pv.id = "aw-pv"; pv.setAttribute("role", "tooltip"); document.body.appendChild(pv); }
    pv.innerHTML = '<div class="k">' + esc(r[0]) + "</div><div>" + esc(String(r[1]).slice(0, 220)) + "</div>" + (r[2] ? '<div class="s">' + esc(String(r[2]).slice(0, 200)) + "</div>" : "");
    var b = a.getBoundingClientRect(), w = Math.min(360, innerWidth - 24);
    pv.style.left = Math.max(12, Math.min(b.left, innerWidth - w - 12)) + "px";
    pv.style.top = (b.bottom + 8 + 140 > innerHeight ? Math.max(8, b.top - 8 - 120) : b.bottom + 8) + "px";
    pv.classList.add("on");
  }
  function hidePv() { clearTimeout(tm); if (pv) pv.classList.remove("on"); }
  var LINKY = /(^|\/)(vulns|actors|ransomware|hotsheet|stories|blog|investigate|country-news)\.html|[?&]q=|^#/;
  document.addEventListener("mouseover", function (e) {
    var a = e.target.closest && e.target.closest("main a[href]"); if (!a || a.closest(".anav")) return;
    if (!LINKY.test(a.getAttribute("href")) && !/^cve-\d{4}-/i.test(a.textContent.trim())) return;
    clearTimeout(tm); tm = setTimeout(function () { catalog().then(function () { if (a.matches(":hover")) showPv(a); }); }, 320);
  });
  document.addEventListener("mouseout", function (e) { var a = e.target.closest && e.target.closest("main a[href]"); if (a && !a.contains(e.relatedTarget)) hidePv(); });
  addEventListener("scroll", hidePv, { passive: true });

  /* ---------- 4. loading placeholders ---------- */
  function skeletons() {
    var main = document.querySelector("main"); if (!main) return;
    var c = main.querySelectorAll("div[id]:empty,ul[id]:empty,tbody[id]:empty,section[id]:empty"), L = [];
    [].forEach.call(c, function (e) { if (e.hidden || e.closest("[hidden],form,#wlc,#em,[data-noskel]") || e.offsetWidth < 220 || /^(sr|so|aw-|an-)/.test(e.id)) return; e.classList.add("aw-skel"); L.push(e); });
    if (!L.length) return;
    var mo = new MutationObserver(function () { L.forEach(function (e) { if (e.firstChild) e.classList.remove("aw-skel"); }); });
    L.forEach(function (e) { mo.observe(e, { childList: true }); });
    setTimeout(function () { L.forEach(function (e) { e.classList.remove("aw-skel"); }); mo.disconnect(); }, 5000);
  }

  /* ---------- 5. one-line takeaway above ranked lists and daily series ----------
     For each section heading, read the rows under it (a label and one number per row). A ranked list gets
     "X leads with N (P% of the total shown), ahead of Y and Z"; a dated series gets its peak and its latest change.
     Sections without clean rows are left alone, so no sentence is ever guessed. */
  var DATE = /^(\d{4}-\d{2}(-\d{2})?|\d{1,2}[\/.]\d{1,2}([\/.]\d{2,4})?|(mon|tue|wed|thu|fri|sat|sun)[a-z]*\b.*|(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\.?\s+\d{1,2}.*|\d{1,2}\s+(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*.*)$/i;
  var VAL = /^[\s$€£]*(\d[\d,]*(\.\d+)?)\s*(%|[KMB]|bn)?\s*$/;
  function fnum(x) { return x >= 1000 ? Math.round(x).toLocaleString() : (x % 1 ? x.toFixed(1) : String(x)); }
  var PK = 0;
  function rowsUnder(h) {
    var box = document.createElement("div"), n = h.nextElementSibling, parts = [];
    while (n && !/^H[12]$/.test(n.tagName) && parts.length < 4) { parts.push(n); n = n.nextElementSibling; }
    var groups = {};
    parts.forEach(function (p) {
      [].forEach.call(p.querySelectorAll("*"), function (e) {
        if (e.children.length || e.closest(".aw-take,.aw-tag,.aw-d")) return;
        var t = e.textContent.trim(), m = t.match(VAL); if (!m) return;
        var row = e.parentElement; while (row && row.textContent.trim() === t && row !== p) row = row.parentElement;
        if (!row || row === p) return;
        if (row.__awn === undefined) { row.__awn = 0; [].forEach.call(row.querySelectorAll("*"), function (x) { if (!x.children.length && VAL.test(x.textContent.trim())) row.__awn++; }); }
        if (row.__awn !== 1) return;   /* one number per row, or the row is not a clean label/value pair */
        var lab = row.textContent.replace(t, "").replace(/\u2605 Watching/g, "").replace(/\s+/g, " ").trim();
        if (!lab || lab.length > 60 || !(/[A-Za-z]{2,}/.test(lab) || DATE.test(lab))) return;
        var par = row.parentElement; if (!par.__awk) par.__awk = "p" + (++PK);
        var k = par.__awk + ">" + row.tagName + "." + row.className; (groups[k] = groups[k] || []).push([lab, parseFloat(m[1].replace(/,/g, "")), m[3] || "", row]);
      });
    });
    var best = null; Object.keys(groups).forEach(function (k) {
      var g = groups[k], seen = {};
      g = g.filter(function (r) { if (seen[r[0]]) return false; seen[r[0]] = 1; return true; });
      if (g.length >= 3 && (!best || g.length > best.length)) best = g;
    });
    return best;
  }
  function takeaway(h) {
    var R = rowsUnder(h); if (!R) return "";
    /* only rows measured in the same unit as most rows: a percentage row never turns counts into percentages */
    var uc = {}; R.forEach(function (r) { uc[r[2]] = (uc[r[2]] || 0) + 1; });
    var mu = Object.keys(uc).sort(function (a, b) { return uc[b] - uc[a]; })[0]; R = R.filter(function (r) { return r[2] === mu; }); if (R.length < 3) return "";
    var unit = mu, isDate = R.filter(function (r) { return DATE.test(r[0]); }).length >= R.length * 0.8;
    if (isDate) {
      var pk = R.reduce(function (a, b) { return b[1] > a[1] ? b : a; }), first = R[0], last = R[R.length - 1];
      var newestLast = first[0] < last[0] || !/^\d{4}-/.test(first[0]) ? true : false, L = newestLast ? last : first, P = newestLast ? R[R.length - 2] : R[1];
      var ch = P && P[1] ? Math.round((L[1] - P[1]) / P[1] * 100) : null;
      return "Peak: " + fnum(pk[1]) + unit + " on " + pk[0] + ". Latest: " + fnum(L[1]) + unit + " on " + L[0] +
        (ch === null ? "." : ch === 0 ? ", unchanged from the one before." : ", " + (ch > 0 ? "up " : "down ") + Math.abs(ch) + "% from the one before.");
    }
    var UNK = /^(unknown|not found|other|others|n\/a|none|unassigned|unattributed|at sea)/i;
    var S0 = R.slice().sort(function (a, b) { return b[1] - a[1]; }), tot = R.reduce(function (a, r) { return a + r[1]; }, 0);
    var unk = S0.filter(function (r) { return UNK.test(r[0]); }), S = S0.filter(function (r) { return !UNK.test(r[0]); }), t = S[0];
    if (S.length < 2) return "";
    var share = unit === "%" || !tot ? null : Math.round(t[1] / tot * 100);
    var s = t[0] + " leads with " + fnum(t[1]) + unit + (share !== null ? " (" + share + "% of the " + fnum(tot) + " shown)" : "");
    s += ", ahead of " + S[1][0] + " (" + fnum(S[1][1]) + unit + ")" + (S[2] ? " and " + S[2][0] + " (" + fnum(S[2][1]) + unit + ")." : ".");
    if (share !== null && share >= 50) s = t[0] + " alone accounts for " + share + "% of the " + fnum(tot) + " shown (" + fnum(t[1]) + "); next is " + S[1][0] + " with " + fnum(S[1][1]) + ".";
    if (unk.length && unk[0][1] >= t[1]) s += " " + fnum(unk[0][1]) + unit + " are listed as \u201c" + unk[0][0] + "\u201d.";
    return s;
  }
  /* Automatic one-line summaries are switched off: they could not tell comparable rows from unrelated ones
     (they added connections to sources, and reported "leads with 0"). Pages write their own summaries. */
  var TAKEAWAYS_ON = false;
  function takeaways() {
    if (!TAKEAWAYS_ON) { [].forEach.call(document.querySelectorAll(".aw-take"), function (t) { t.remove(); }); return; }
    var main = document.querySelector("main"); if (!main || page === "brief") return;
    [].forEach.call(main.querySelectorAll("h2"), function (h) {
      if (h.closest(".pro-hero,#aw-pv,form,.anav,#wlc,#em")) return;
      var s; try { s = takeaway(h); } catch (e) { s = ""; }
      var p = h.nextElementSibling && h.nextElementSibling.classList.contains("aw-take") ? h.nextElementSibling : null;
      if (!s) { if (p) p.remove(); return; }
      if (!p) { p = document.createElement("p"); p.className = "aw-take"; h.parentNode.insertBefore(p, h.nextSibling); }
      if (p.textContent !== s) p.textContent = s;
    });
  }
  css.textContent += ".aw-take{margin:2px 0 10px!important;max-width:68ch;font:500 14.5px/1.5 var(--a-sans,system-ui)!important;color:var(--a-ink,#fff)!important;letter-spacing:0!important;text-transform:none!important}";

  function numbers() {
    var main = document.querySelector("main"); if (!main) return;
    [].forEach.call(main.querySelectorAll("td,th,span,b,strong,div,time"), function (e) {
      if (e.children.length || e.classList.contains("aw-num")) return;
      var t = e.textContent.trim(); if (t && t.length <= 18 && /^[\s$€£+\-−]*\d[\d,.\s:%\-\/]*[A-Za-z%]{0,3}$/.test(t)) e.classList.add("aw-num");
    });
  }
  css.textContent += ".aw-num{font-variant-numeric:tabular-nums lining-nums}";
  /* ---------- 6. arriving from a search result: open and show the item itself ----------
     A link such as vulns.html?q=CVE-2026-1234, actors.html?q=Axiom or ransomware.html?g=qilin lands on that one item:
     its row is opened (if it folds), highlighted and scrolled into view, so the reader never has to search again. */
  function focusFromLink() {
    if (/^(investigate|datalab|dossier|stories|globe|pulse|brief|hotsheet)$/.test(page)) return;
    var p = new URLSearchParams(location.search), q = (p.get("q") || p.get("g") || "").trim(); if (!q) return;
    var ql = q.toLowerCase(), tries = 0;
    var esc = ql.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), wb = new RegExp("(^|[^a-z0-9])" + esc + "($|[^a-z0-9])", "i");
    (function look() {
      var main = document.querySelector("main"); if (!main) return;
      var best = null;
      [].some.call(main.querySelectorAll("details"), function (d) { var s = d.querySelector("summary"); if (s && wb.test(s.textContent)) { best = d; return true; } });
      if (!best) [].some.call(main.querySelectorAll("tr"), function (tr) { var c = tr.querySelector("td"); if (c && c.textContent.trim().toLowerCase() === ql) { best = tr; return true; } });
      if (!best) [].some.call(main.querySelectorAll("h2,h3,.card b,li b"), function (h) { if (h.textContent.trim().toLowerCase() === ql) { best = h.closest("li,.card,section,article") || h; return true; } });
      if (!best) { if (++tries < 40) setTimeout(look, 200); return; }
      if (best.tagName === "DETAILS") best.open = true;
      best.classList.add("aw-focus");
      try { best.scrollIntoView({ block: "center", behavior: reduce ? "auto" : "smooth" }); } catch (e) { best.scrollIntoView(); }
      setTimeout(function () { best.classList.add("aw-focus-done"); }, 2600);
    })();
  }
  css.textContent += ".aw-focus{outline:2px solid var(--a-iris,#7AA7E0);outline-offset:4px;border-radius:6px;transition:outline-color 1.2s}.aw-focus.aw-focus-done{outline-color:rgba(122,167,224,.35)}";
  /* ---------- run ---------- */
  function start() {
    focusFromLink();
    if (page === "globe") { markMap(); setInterval(markMap, 1200); addEventListener("argos-watch", markMap); addEventListener("storage", markMap); return; }
    skeletons();
    setTimeout(function () { busy = true; numbers(); takeaways(); markPage(); deltas(); capCharts(); }, 900); setTimeout(capCharts, 2500); setTimeout(capCharts, 6000);
    var main = document.querySelector("main"), q;
    if (main && window.MutationObserver) new MutationObserver(function () { if (busy) return; clearTimeout(q); q = setTimeout(function () { busy = true; numbers(); takeaways(); markPage(); capCharts(); }, 500); }).observe(main, { childList: true, subtree: true });
    addEventListener("argos-watch", markPage);
    addEventListener("storage", function (e) { if (e.key === "argos_watch") markPage(); });
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start); else start();
})();

/* Outside websites never load inside an embedded view: any link to another site clicked inside a frame opens in a new tab. */
(function(){if(window.__argosExtLinks)return;window.__argosExtLinks=1;var framed=false;try{framed=self!==top}catch(e){framed=true}if(!framed)return;
document.addEventListener("click",function(e){var a=e.target&&e.target.closest&&e.target.closest("a[href]");if(!a||a.target==="_blank"||a.target==="_top"||a.target==="_parent")return;var u;try{u=new URL(a.href,location.href)}catch(x){return}if(!/^https?:$/.test(u.protocol)||u.origin===location.origin)return;a.target="_blank";a.rel="noopener noreferrer"},true)})();
