/* Data Lab search box: suggestions while you type, aware of the query syntax. Browser only; names come from files the page already
   publishes (actor_links.json, data/tags.json, kev.json, country_risk.json, data/ioc_tag_index.json). Nothing is sent anywhere.
   Keys: Down/Up choose, Tab or Enter on a chosen row accepts it, Esc closes. Enter with nothing chosen searches as before. */
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory;
  else factory(root);
})(typeof self !== "undefined" ? self : this, function (W) {
  "use strict";
  var TYPES = ["actor", "family", "group", "country", "cve", "vendor", "tag", "sector", "attack", "ip", "domain", "hash"];
  var HINT = { actor: "threat actor", family: "malware family", group: "ransomware or actor group", country: "country", cve: "CVE", vendor: "vendor", tag: "topic or technique tag", sector: "sector", attack: "ATT&CK technique", ip: "IP address", domain: "domain", hash: "file hash" };
  var OPS = [["AND", "related: share another named object"], ["OR", "either term"], ["NOT", "leave this out"], ["=", "both in the same item"]];
  var LAST = [["7d", "last 7 days"], ["30d", "last 30 days"], ["90d", "last 90 days"], ["6m", "last 6 months"], ["1y", "last year"]];
  var MAX = 8, IDX = null, LOADING = null;

  function lc(s) { return String(s || "").toLowerCase(); }
  function add(map, k, l, w) { k = lc(l); if (!k || k.length < 2) return; var e = map[k]; if (!e) map[k] = { l: String(l), s: k, w: w || 1 }; else e.w += w || 1; }
  function toList(m) { return Object.keys(m).map(function (k) { return m[k]; }); }
  function build(R) {
    var al = R[0] || {}, tg = R[1] || {}, kev = R[2] || {}, ioc = R[3] || {}, cr = R[4] || {};
    var I = { actor: {}, family: {}, group: {}, country: {}, cve: {}, vendor: {}, tag: {}, sector: {}, attack: {} };
    (al.groups || []).forEach(function (g) { add(I.actor, 0, g.n, 5); (g.a || []).forEach(function (a) { add(I.actor, 0, a, 2); }); });
    (al.soft || []).forEach(function (s) { add(I.family, 0, s.n, 3); (s.a || []).forEach(function (a) { add(I.family, 0, a, 1); }); });
    Object.keys(al.tech || {}).forEach(function (id) { add(I.attack, 0, id, 4); add(I.attack, 0, al.tech[id], 2); });
    (al.tac || []).forEach(function (t) { add(I.attack, 0, t.n, 3); });
    Object.keys(ioc.actors || {}).forEach(function (k) { add(I.actor, 0, ioc.actors[k].name, 1 + Math.log(1 + ioc.actors[k].n)); });
    Object.keys(ioc.families || {}).forEach(function (k) { add(I.family, 0, ioc.families[k].name, 1 + Math.log(1 + ioc.families[k].n)); });
    Object.keys(tg.items || {}).forEach(function (k) {
      (tg.items[k].t || []).forEach(function (x) {
        var ty = x[0], nm = x[1];
        if (ty === "actor") { add(I.actor, 0, nm, 1); add(I.group, 0, nm, 1); }
        else if (ty === "malware") add(I.family, 0, nm, 1);
        else if (ty === "country") add(I.country, 0, nm, 1);
        else if (ty === "cve") add(I.cve, 0, nm, 1);
        else if (ty === "sector") add(I.sector, 0, nm, 1);
        else if (ty === "tech" || ty === "subject") add(I.tag, 0, nm, 1);
        else if (ty === "org") add(I.vendor, 0, nm, 0.5);
      });
    });
    (kev.vulnerabilities || []).forEach(function (v) { add(I.cve, 0, v.cveID, 3); add(I.vendor, 0, v.vendorProject, 2); });
    (cr.countries || []).forEach(function (c) { add(I.country, 0, c.name, 5); });
    var out = {};
    Object.keys(I).forEach(function (t) { out[t] = toList(I[t]); });
    out.group = out.group.concat(out.actor.filter(function () { return false; }));
    return out;
  }
  function getJSON(u) { return W.fetch(u).then(function (r) { if (!r.ok) throw 0; return r.json(); }).catch(function () { return null; }); }
  function load() {
    if (IDX) return Promise.resolve(IDX);
    if (!LOADING) LOADING = Promise.all(["actor_links.json", "data/tags.json", "kev.json", "data/ioc_tag_index.json", "country_risk.json"].map(getJSON)).then(function (R) { IDX = build(R); return IDX; });
    return LOADING;
  }

  /* Where is the word being typed, and what kind of word is it. Pure; used by the tests. */
  function context(text, caret) {
    var s = String(text || ""), c = Math.max(0, Math.min(caret == null ? s.length : caret, s.length)), q = 0, i, start = 0;
    for (i = 0; i < c; i++) { if (s[i] === '"') q ^= 1; }
    if (q) { start = s.lastIndexOf('"', c - 1); var kq = /([a-z]+:)$/i.exec(s.slice(0, start)); if (kq) start -= kq[1].length; }
    else { start = c; while (start > 0 && !/[\s()=]/.test(s[start - 1])) start--; }
    var raw = s.slice(start, c), neg = "";
    if (!q && raw[0] === "-" && raw.length >= 1) { neg = "-"; raw = raw.slice(1); }
    var before = s.slice(0, start).replace(/\s+$/, ""), prevTerm = before.length > 0 && !/(\(|=|\bAND|\bOR|\bNOT)$/i.test(before);
    return { start: start, end: c, raw: raw, neg: neg, prevTerm: prevTerm, atSpace: !raw && (c === 0 || /\s/.test(s[c - 1])) };
  }
  function score(label, p) {
    var l = lc(label), i = l.indexOf(p);
    if (i < 0) return -1;
    if (i === 0) return 3;
    if (/[^a-z0-9]/.test(l[i - 1])) return 2;
    return 1;
  }
  function pick(list, p, limit, ty) {
    var out = [];
    list.forEach(function (e) { var sc = p ? score(e.l, p) : 1; if (sc > 0) out.push({ e: e, sc: sc }); });
    out.sort(function (a, b) { return b.sc - a.sc || b.e.w - a.e.w || a.e.l.length - b.e.l.length; });
    return out.slice(0, limit).map(function (o) { return { label: o.e.l, ty: ty, sc: o.sc, w: o.e.w }; });
  }
  function quote(v) { return /[\s()=]/.test(v) ? '"' + v.replace(/"/g, "") + '"' : v; }

  /* Suggestions for the word at the caret: [{label, hint, insert, keep}] (keep = no trailing space, more to type). */
  function suggest(text, caret, idx) {
    var cx = context(text, caret), raw = cx.raw, out = [], m;
    idx = idx || {};
    var p = lc(raw);
    if ((m = /^(type|last):(.*)$/i.exec(raw))) {
      var kind = lc(m[1]), v = lc(m[2]);
      if (kind === "type") TYPES.forEach(function (t) { if (!v || t.indexOf(v) === 0) out.push({ label: "type:" + t, hint: "only items with a " + HINT[t], insert: neg(cx) + "type:" + t }); });
      else LAST.forEach(function (x) { if (!v || x[0].indexOf(v) === 0) out.push({ label: "last:" + x[0], hint: x[1], insert: neg(cx) + "last:" + x[0] }); });
      return out.slice(0, MAX);
    }
    if ((m = /^([a-z]+):"?([^"]*)"?$/i.exec(raw)) && TYPES.indexOf(lc(m[1])) >= 0) {
      var ty = lc(m[1]), val = lc(m[2]);
      if (ty === "ip" || ty === "domain" || ty === "hash") return [];
      pick(idx[ty] || [], val, MAX, ty).forEach(function (x) { out.push({ label: x.label, hint: HINT[ty], insert: neg(cx) + ty + ":" + quote(x.label) }); });
      return out;
    }
    if (!raw) {
      if (cx.atSpace && cx.prevTerm) OPS.forEach(function (o) { out.push({ label: o[0], hint: o[1], insert: o[0] }); });
      return out;
    }
    if (p.length >= 2 || (p.length === 1 && /[a-z]/.test(p))) {
      TYPES.forEach(function (t) { if (t.indexOf(p) === 0 && t !== p) out.push({ label: t + ":", hint: "limit to a " + HINT[t], insert: neg(cx) + t + ":", keep: 1 }); });
      ["type", "last"].forEach(function (f) { if (f.indexOf(p) === 0 && f !== p) out.push({ label: f + ":", hint: f === "type" ? "keep items with an object of one type" : "only recent items, e.g. last:30d", insert: neg(cx) + f + ":", keep: 1 }); });
      if (cx.prevTerm && p.length >= 2) OPS.forEach(function (o) { if (/^[a-z]/i.test(o[0]) && lc(o[0]).indexOf(p) === 0 && lc(o[0]) !== p) out.push({ label: o[0], hint: o[1], insert: o[0] }); });
    }
    if (p.length >= 2) {
      var seen = {}, names = [];
      ["actor", "family", "country", "cve", "vendor", "sector", "tag", "attack"].forEach(function (t) {
        pick(idx[t] || [], p, 4, t).forEach(function (x) { var k = lc(x.label); if (seen[k] && seen[k].sc >= x.sc) return; seen[k] = x; });
      });
      Object.keys(seen).forEach(function (k) { names.push(seen[k]); });
      names.sort(function (a, b) { return b.sc - a.sc || b.w - a.w; });
      names.slice(0, MAX).forEach(function (x) { out.push({ label: x.label, hint: HINT[x.ty], insert: neg(cx) + quote(x.label) }); });
    }
    return out.slice(0, MAX);
  }
  function neg(cx) { return cx.neg || ""; }

  /* Put the chosen text where the word was. Returns {text, caret}. */
  function apply(text, caret, s) {
    var cx = context(text, caret), tail = text.slice(cx.end), add = s.keep ? "" : " ";
    if (!s.keep && /^\s/.test(tail)) add = "";
    var t = text.slice(0, cx.start) + s.insert + add + tail;
    return { text: t, caret: cx.start + s.insert.length + add.length };
  }

  function attach(doc) {
    doc = doc || W.document;
    var inp = doc.getElementById("sx-q"), form = doc.getElementById("sx-f");
    if (!inp || !form || inp.getAttribute("data-sg")) return null;
    inp.setAttribute("data-sg", "1");
    var box = doc.createElement("div"), sel = -1, cur = [];
    box.id = "sx-sg"; box.className = "sx-sg"; box.setAttribute("role", "listbox"); box.setAttribute("aria-label", "Search suggestions"); box.hidden = true;
    if (!doc.getElementById("sx-sg-css")) {
      var st = doc.createElement("style"); st.id = "sx-sg-css";
      st.textContent = ".sx-f{position:relative}.sx-sg{position:absolute;z-index:30;top:100%;margin-top:4px;background:var(--card,#fff);color:inherit;border:.5px solid rgba(120,120,128,.45);border-radius:12px;box-shadow:0 8px 28px rgba(0,0,0,.22);overflow:hidden;max-width:calc(100vw - 24px)}.sx-sg[hidden]{display:none}.sx-sg div[role=option]{display:flex;justify-content:space-between;gap:12px;padding:9px 14px;cursor:pointer;font-size:14px}.sx-sg div[role=option][aria-selected=true],.sx-sg div[role=option]:hover{background:rgba(10,132,255,.16)}.sx-sg small{opacity:.65;font-size:12px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}.sx-sg b{font-weight:600;white-space:nowrap}";
      doc.head.appendChild(st);
    }
    form.appendChild(box);
    inp.setAttribute("role", "combobox"); inp.setAttribute("aria-autocomplete", "list"); inp.setAttribute("aria-controls", "sx-sg"); inp.setAttribute("aria-expanded", "false");
    function esc(s) { return String(s).replace(/[&<>"]/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]; }); }
    function close() { box.hidden = true; sel = -1; cur = []; inp.setAttribute("aria-expanded", "false"); inp.removeAttribute("aria-activedescendant"); }
    function mark() {
      [].forEach.call(box.children, function (el, i) { el.setAttribute("aria-selected", i === sel ? "true" : "false"); });
      if (sel >= 0) inp.setAttribute("aria-activedescendant", "sx-sg-" + sel); else inp.removeAttribute("aria-activedescendant");
    }
    function open(list) {
      cur = list; sel = -1;
      if (!list.length) return close();
      box.innerHTML = list.map(function (s, i) { return '<div role="option" id="sx-sg-' + i + '" data-i="' + i + '" aria-selected="false"><b>' + esc(s.label) + "</b><small>" + esc(s.hint) + "</small></div>"; }).join("");
      box.style.left = inp.offsetLeft + "px"; box.style.minWidth = Math.min(inp.offsetWidth, 520) + "px";
      box.hidden = false; inp.setAttribute("aria-expanded", "true");
    }
    function accept(i) {
      var s = cur[i]; if (!s) return;
      var r = apply(inp.value, inp.selectionStart == null ? inp.value.length : inp.selectionStart, s);
      inp.value = r.text; try { inp.setSelectionRange(r.caret, r.caret); } catch (e) {}
      close(); inp.dispatchEvent(new W.Event("input", { bubbles: true }));
    }
    function refresh() {
      var c = inp.selectionStart == null ? inp.value.length : inp.selectionStart, v = inp.value;
      if (!v.trim()) return close();
      load().then(function (idx) { if (inp.value === v) open(suggest(v, c, idx)); });
    }
    inp.addEventListener("input", refresh);
    inp.addEventListener("click", function () { if (inp.value) refresh(); });
    inp.addEventListener("focus", function () { load(); });
    inp.addEventListener("blur", function () { setTimeout(close, 150); });
    inp.addEventListener("keydown", function (e) {
      var k = e.key, open_ = !box.hidden && cur.length;
      if (k === "Escape") { if (open_) { close(); e.preventDefault(); } return; }
      if (!open_) return;
      if (k === "ArrowDown") { sel = (sel + 1) % cur.length; mark(); e.preventDefault(); }
      else if (k === "ArrowUp") { sel = sel <= 0 ? cur.length - 1 : sel - 1; mark(); e.preventDefault(); }
      else if (k === "Tab") { accept(sel >= 0 ? sel : 0); e.preventDefault(); }
      else if (k === "Enter" && sel >= 0) { accept(sel); e.preventDefault(); }
    });
    box.addEventListener("mousedown", function (e) { var el = e.target.closest && e.target.closest("[data-i]"); if (el) { e.preventDefault(); accept(+el.getAttribute("data-i")); } });
    form.addEventListener("submit", close);
    return { close: close, accept: accept, refresh: refresh, box: box };
  }
  var API = { suggest: suggest, context: context, apply: apply, build: build, load: load, attach: attach, _set: function (i) { IDX = i; } };
  W.ArgosSuggest = API;
  if (W.document && typeof W.document.addEventListener === "function" && !W.__sgNoAuto) {
    if (W.document.readyState === "loading") W.document.addEventListener("DOMContentLoaded", function () { attach(); }); else attach();
  }
  return API;
});
