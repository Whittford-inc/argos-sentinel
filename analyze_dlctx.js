/* Data Lab context for the Argos analyzer. Pure functions: given the actor or family names found on tagged indicators and Data Lab's
   own datalab.json, say whether Data Lab tracks that name and what it currently shows. Nothing is fetched here and nothing about the
   sample is sent anywhere; the page loads datalab.json (a same-site static file) only when a tagged name exists. */
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory();
  else root.ArgosDlCtx = factory();
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";
  function norm(x) { return String(x || "").toLowerCase().replace(/[^a-z0-9]+/g, ""); }
  function esc(x) { return String(x == null ? "" : x).replace(/[&<>"']/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]; }); }
  function lastIdx(s) { var v = (s && s.v) || []; for (var i = v.length - 1; i >= 0; i--) if (v[i] != null) return i; return -1; }
  function ageDays(s, now) {
    var i = lastIdx(s); if (i < 0 || !s.s) return null; var p = s.s.split("-"), n = now || new Date();
    return Math.max(0, Math.floor((Date.UTC(n.getUTCFullYear(), n.getUTCMonth(), n.getUTCDate()) - (Date.UTC(+p[0], +p[1] - 1, +p[2]) + i * 864e5)) / 864e5));
  }
  function ageText(a) { return a == null ? "no data" : a === 0 ? "today" : a === 1 ? "yesterday" : a + " days ago"; }
  /* names: array of strings. D: parsed datalab.json. Returns {matches:[...], unmatched:[...]} */
  function contextFor(names, D, now) {
    var out = { matches: [], unmatched: [] }; if (!D || !D.series) { out.unmatched = (names || []).slice(); out.unavailable = true; return out; }
    var idx = {}; Object.keys(D.series).forEach(function (id) {
      var m = /^(?:rw:g:|kev:v:)(.+)$/.exec(id); if (m) { var k = norm(m[1]); if (k.length >= 3 && !idx[k]) idx[k] = id; }
    });
    var fnd = {}; (D.findings || []).forEach(function (f) { fnd[f.id] = f; });
    var seen = {};
    (names || []).forEach(function (n) {
      var id = idx[norm(n)];
      if (!id || seen[id]) { if (!id) out.unmatched.push(n); return; }
      seen[id] = 1; var s = D.series[id], r = (D.res && D.res[id]) || {}, f = fnd[id], a = ageDays(s, now);
      out.matches.push({ name: n, id: id, label: s.l, kind: id.indexOf("rw:g:") === 0 ? "ransomware group" : "KEV vendor", ratio: r.ratio == null ? null : r.ratio, q: r.q == null ? null : r.q, rec: r.rec, exp: r.exp,
        sowhat: f ? f.sowhat || null : null, flagged: !!f, ageDays: a, age: ageText(a), stale: a == null || a > 7 });
    });
    return out;
  }
  function html(ctx, dlq) {
    var h = '<div class="an-c" id="an-dlctx-card"><h2>Data Lab context</h2>';
    if (!ctx.matches.length) {
      if (ctx.unavailable) return h + '<div class="an-s">Data Lab data could not be loaded, so nothing is shown here. The links still work.</div><div class="an-row" style="margin-top:6px">' + ctx.unmatched.slice(0, 4).map(function (n) { return '<a class="an-btn g" href="' + esc(dlq(n)) + '">Search Data Lab: ' + esc(n.length > 24 ? n.slice(0, 22) + "…" : n) + "</a>"; }).join("") + "</div></div>";
      return h + '<div class="an-s">Data Lab does not track a series for ' + ctx.unmatched.slice(0, 6).map(esc).join(", ") + ". That is common: only ransomware groups and KEV vendors have daily series.</div>" +
        '<div class="an-row" style="margin-top:6px">' + ctx.unmatched.slice(0, 4).map(function (n) { return '<a class="an-btn g" href="' + esc(dlq(n)) + '">Search Data Lab: ' + esc(n.length > 24 ? n.slice(0, 22) + "…" : n) + "</a>"; }).join("") + "</div></div>";
    }
    h += '<div class="an-s">What Data Lab shows right now for the actors or families named by tagged indicators. A recent rise does not make this sample part of it.</div>';
    h += ctx.matches.map(function (m) {
      var chg = m.ratio == null ? "" : (m.ratio >= 1 ? "×" + (m.ratio >= 10 ? Math.round(m.ratio) : m.ratio.toFixed(1)) : "×" + m.ratio.toFixed(2)) + " versus its prior pace";
      return '<div class="an-f"><div><b>' + esc(m.name) + '</b> <span class="an-mut">· ' + esc(m.kind) + " · updated " + esc(m.age) + (m.stale ? " (stale)" : "") + "</span></div>" +
        (m.sowhat ? '<div class="an-s">' + esc(m.sowhat) + "</div>" : '<div class="an-s">' + (chg ? esc(chg) + ", " : "") + (m.flagged ? "flagged" : "no unusual change flagged") + " in the last check.</div>") +
        '<div class="an-row"><a class="an-btn g" href="datalab.html#s=' + encodeURIComponent(m.id) + '">Plot in Data Lab</a><a class="an-btn g" href="' + esc(dlq(m.name)) + '">Search Data Lab</a></div></div>';
    }).join("");
    if (ctx.unmatched.length) h += '<div class="an-mut">No Data Lab series for: ' + ctx.unmatched.slice(0, 6).map(esc).join(", ") + ".</div>";
    return h + "</div>";
  }
  return { norm: norm, contextFor: contextFor, html: html, ageDays: ageDays };
});
