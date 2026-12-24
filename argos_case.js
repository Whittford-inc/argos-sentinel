/* Argos case board logic: no accounts, no server. A case lives in the URL fragment and in exported JSON files only.
   Works in browsers (window.ArgosCase) and node (module.exports) so it can be tested without a DOM. */
(function (root) {
  "use strict";
  var TYPES = ["actor", "technique", "tool", "cve", "indicator", "country", "sector", "article", "note"];
  var KINDS = ["documented", "tested", "lead"];
  var MAX = { items: 60, links: 120, text: 600, name: 120, url: 500, urlChars: 7000 };

  function clip(s, n) { return String(s == null ? "" : s).replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/g, "").slice(0, n); }
  function isUrl(u) { return /^https?:\/\/[^\s<>"']+$/i.test(u || "") && u.length <= MAX.url; }
  function key(type, id) { return type + ":" + String(id).toLowerCase(); }

  function newCase(title) { return { v: 1, title: clip(title || "Untitled case", MAX.name), items: [], links: [] }; }

  function addItem(c, it) {
    if (!it || TYPES.indexOf(it.type) < 0 || !it.id) return { ok: false, why: "unknown type or missing id" };
    if (c.items.length >= MAX.items) return { ok: false, why: "case is full (" + MAX.items + " items)" };
    var k = key(it.type, it.id);
    if (c.items.some(function (x) { return key(x.type, x.id) === k; })) return { ok: false, why: "already on the board" };
    var o = { type: it.type, id: clip(it.id, MAX.name), name: clip(it.name || it.id, MAX.name) };
    if (it.type === "note") o.text = clip(it.text, MAX.text);
    if (it.u && isUrl(it.u)) o.u = it.u;
    c.items.push(o); return { ok: true, item: o };
  }
  function addNote(c, text) {
    var t = clip(text, MAX.text).trim(); if (!t) return { ok: false, why: "empty note" };
    var h = 5381; for (var i = 0; i < t.length; i++) h = ((h * 33) ^ t.charCodeAt(i)) >>> 0;
    return addItem(c, { type: "note", id: "n" + h.toString(36), name: t.slice(0, 40), text: t });
  }
  function removeItem(c, type, id) {
    var k = key(type, id), before = c.items.length;
    c.items = c.items.filter(function (x) { return key(x.type, x.id) !== k; });
    c.links = c.links.filter(function (l) { return l.a !== k && l.b !== k; });
    return before !== c.items.length;
  }
  /* Honesty guard: a link is "documented" only with a real source URL. A lead is never silently upgraded. */
  function addLink(c, a, b, kind, why, url) {
    if (c.links.length >= MAX.links) return { ok: false, why: "too many links" };
    if (KINDS.indexOf(kind) < 0) return { ok: false, why: "unknown kind" };
    var ka = key(a.type, a.id), kb = key(b.type, b.id);
    if (ka === kb) return { ok: false, why: "cannot link an item to itself" };
    var have = function (k) { return c.items.some(function (x) { return key(x.type, x.id) === k; }); };
    if (!have(ka) || !have(kb)) return { ok: false, why: "both items must be on the board" };
    if (kind === "documented" && !isUrl(url)) return { ok: false, why: "a documented link needs a source URL; use lead instead" };
    if (url && !isUrl(url)) return { ok: false, why: "source must be an http(s) URL" };
    var pair = ka < kb ? [ka, kb] : [kb, ka];
    if (c.links.some(function (l) { return l.a === pair[0] && l.b === pair[1] && l.kind === kind; })) return { ok: false, why: "link already exists" };
    var o = { a: pair[0], b: pair[1], kind: kind, why: clip(why, MAX.text) }; if (url) o.u = url;
    c.links.push(o); return { ok: true, link: o };
  }
  function removeLink(c, i) { if (i >= 0 && i < c.links.length) { c.links.splice(i, 1); return true; } return false; }

  /* Validate and clean untrusted input (URL fragment or imported file). Never throws; returns {ok, case|why, dropped}. */
  function sanitize(raw) {
    var o = raw; if (!o || typeof o !== "object" || Array.isArray(o)) return { ok: false, why: "not a case object" };
    if (o.v !== 1) return { ok: false, why: "unsupported version" };
    var c = newCase(o.title), dropped = 0;
    (Array.isArray(o.items) ? o.items : []).forEach(function (it) { if (!(it && typeof it === "object" && addItem(c, it).ok)) dropped++; });
    (Array.isArray(o.links) ? o.links : []).forEach(function (l) {
      if (!l || typeof l.a !== "string" || typeof l.b !== "string") { dropped++; return; }
      var f = function (k) { var p = k.split(":"); var type = p.shift(); var id = p.join(":"); return c.items.filter(function (x) { return key(x.type, x.id) === k; })[0] || { type: type, id: id }; };
      var r = addLink(c, f(l.a), f(l.b), l.kind, l.why, l.u); if (!r.ok) dropped++;
    });
    return { ok: true, case: c, dropped: dropped };
  }

  function b64(s) {
    if (typeof Buffer !== "undefined") return Buffer.from(s, "utf8").toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    var bin = unescape(encodeURIComponent(s)); return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  function unb64(t) {
    t = t.replace(/-/g, "+").replace(/_/g, "/"); while (t.length % 4) t += "=";
    if (typeof Buffer !== "undefined") return Buffer.from(t, "base64").toString("utf8");
    return decodeURIComponent(escape(atob(t)));
  }
  function encode(c) { return b64(JSON.stringify(c)); }
  function decode(t) {
    try { if (!t || t.length > MAX.urlChars * 2) return { ok: false, why: "empty or too long" }; return sanitize(JSON.parse(unb64(t))); }
    catch (e) { return { ok: false, why: "could not read case from the link" }; }
  }
  function fits(c) { return encode(c).length <= MAX.urlChars; }
  function exportJSON(c) { return JSON.stringify({ v: 1, title: c.title, items: c.items, links: c.links }, null, 1); }
  function importJSON(text) { try { return sanitize(JSON.parse(text)); } catch (e) { return { ok: false, why: "not valid JSON" }; } }

  /* Resolve a typed query to objects. D = { links (actor_links.json), tech (name->id map is in links.tech), origin }. */
  function resolve(q, D) {
    q = String(q || "").trim(); if (!q) return [];
    var out = [], lq = q.toLowerCase(), L = D.links || {};
    var m;
    if ((m = /^CVE-\d{4}-\d{4,7}$/i.exec(q))) return [{ type: "cve", id: q.toUpperCase(), name: q.toUpperCase(), u: "https://nvd.nist.gov/vuln/detail/" + q.toUpperCase() }];
    if (/^T\d{4}(\.\d{3})?$/i.test(q)) { var tid = q.toUpperCase(); return [{ type: "technique", id: tid, name: (L.tech && L.tech[tid]) || tid, u: "https://attack.mitre.org/techniques/" + tid.replace(".", "/") + "/" }]; }
    if (/^G\d{4}$/i.test(q)) { var g = (L.groups || []).filter(function (x) { return x.id === q.toUpperCase(); })[0]; if (g) return [{ type: "actor", id: g.id, name: g.n, u: g.u }]; }
    if (/^(\d{1,3}\.){3}\d{1,3}$/.test(q) || /^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$/i.test(q) || /^[a-z0-9-]+(\.[a-z0-9-]+)+$/i.test(q))
      out.push({ type: "indicator", id: q, name: q.replace(/\./g, "[.]") === q ? q : q });
    (L.groups || []).forEach(function (g) {
      var names = [g.n].concat(g.a || []);
      if (names.some(function (n) { return n.toLowerCase() === lq; })) out.unshift({ type: "actor", id: g.id, name: g.n, u: g.u, why: "name or alias match" });
      else if (lq.length >= 3 && names.some(function (n) { return n.toLowerCase().indexOf(lq) >= 0; })) out.push({ type: "actor", id: g.id, name: g.n, u: g.u, why: "partial name match" });
    });
    (L.soft || []).forEach(function (s) {
      var names = [s.n].concat(s.a || []);
      if (names.some(function (n) { return n.toLowerCase() === lq; })) out.unshift({ type: "tool", id: s.id, name: s.n, u: s.u });
    });
    if (L.tech && lq.length >= 3) Object.keys(L.tech).forEach(function (id) { if (L.tech[id].toLowerCase().indexOf(lq) >= 0) out.push({ type: "technique", id: id, name: L.tech[id], u: "https://attack.mitre.org/techniques/" + id.replace(".", "/") + "/" }); });
    return out.slice(0, 12);
  }

  /* Suggest links between actors already on the board from correlations.json. Always kind "lead", always inferred. */
  function suggest(c, corr) {
    var ids = {}; c.items.forEach(function (x) { if (x.type === "actor") ids[x.id] = 1; });
    var out = [];
    ((corr && corr.links) || []).forEach(function (l) {
      if (ids[l.a] && ids[l.b]) {
        var ka = key("actor", l.a), kb = key("actor", l.b), pair = ka < kb ? [ka, kb] : [kb, ka];
        if (c.links.some(function (x) { return x.a === pair[0] && x.b === pair[1]; })) return;
        var u = null; (l.parts || []).some(function (p) { return (p.items || []).some(function (i) { if (i.u) { u = i.u; return true; } }); });
        out.push({ a: { type: "actor", id: l.a }, b: { type: "actor", id: l.b }, why: "Inferred, not proof: " + l.why, score: l.score, u: u });
      }
    });
    return out.sort(function (x, y) { return y.score - x.score; });
  }

  /* Plain text briefing of the board, every line labelled by kind. */
  function briefing(c) {
    var nm = {}; c.items.forEach(function (x) { nm[key(x.type, x.id)] = x; });
    var L = ["CASE: " + c.title, "Objects: " + c.items.length + "  Links: " + c.links.length, ""];
    c.items.forEach(function (x) { L.push("- [" + x.type + "] " + x.name + (x.type === "note" ? ": " + x.text : "") + (x.u ? " <" + x.u + ">" : "")); });
    L.push("");
    c.links.forEach(function (l) { L.push("* " + (nm[l.a] || {}).name + " <-> " + (nm[l.b] || {}).name + " [" + l.kind.toUpperCase() + (l.kind === "lead" ? ", inferred, not proof" : "") + "] " + (l.why || "") + (l.u ? " <" + l.u + ">" : "")); });
    return L.join("\n");
  }

  var API = { TYPES: TYPES, KINDS: KINDS, MAX: MAX, newCase: newCase, addItem: addItem, addNote: addNote, removeItem: removeItem, addLink: addLink, removeLink: removeLink, sanitize: sanitize, encode: encode, decode: decode, fits: fits, exportJSON: exportJSON, importJSON: importJSON, resolve: resolve, suggest: suggest, briefing: briefing };
  if (typeof module !== "undefined" && module.exports) module.exports = API; else root.ArgosCase = API;
})(typeof window !== "undefined" ? window : this);
