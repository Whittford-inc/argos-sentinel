/* Argos object explorer core: pure logic over ontology.json (no DOM). Used by explorer.html and tests/explorer.test.js.
   Honesty rules: a path is only as strong as its weakest link; hub nodes are skipped unless the caller allows them. */
(function (root) {
  "use strict";
  var RANK = { documented: 3, reported: 2, lead: 1, inferred: 0 };
  function build(ont) {
    var objs = ont.objects || [], links = ont.links || [], adj = objs.map(function () { return []; });
    links.forEach(function (l, i) {
      if (!objs[l.a] || !objs[l.b]) return;
      adj[l.a].push({ to: l.b, li: i }); adj[l.b].push({ to: l.a, li: i });
    });
    var byId = {};
    objs.forEach(function (o, i) { byId[o.id] = i; });
    var aliasOf = {};
    links.forEach(function (l) {
      if (l.type === "aliased-as") (aliasOf[l.b] = aliasOf[l.b] || []).push(l.a);
    });
    return { objs: objs, links: links, adj: adj, byId: byId, aliasOf: aliasOf };
  }
  function norm(s) { return String(s || "").toLowerCase().replace(/[^a-z0-9.]+/g, " ").trim(); }
  /* Resolve free text to objects: exact id (T1059, G0007, S0154), exact name/alias, then whole-word prefix. Max n results. */
  function search(G, q, n) {
    n = n || 12; var t = norm(q); if (!t) return [];
    var out = [], seen = {};
    function add(i, why, pri) { if (seen[i] !== undefined) return; seen[i] = 1; out.push({ i: i, why: why, pri: pri }); }
    G.objs.forEach(function (o, i) {
      var idp = o.id.split(":").slice(1).join(":").toLowerCase();
      var urlId = ((o.url || "").match(/\/(G\d{4}|S\d{4}|T\d{4}(?:\/\d{3})?)\/?$/i) || [])[1];
      if (idp === t || (urlId && norm(urlId.replace("/", ".")) === t)) add(i, "id match", 0);
    });
    G.objs.forEach(function (o, i) {
      var nm = norm(o.name);
      if (nm === t) { if (o.type === "alias") (G.aliasOf[i] || []).forEach(function (a) { add(a, "alias \u201c" + o.name + "\u201d", 1); }); else add(i, "name match", 1); }
    });
    G.objs.forEach(function (o, i) {
      if (o.type === "alias") return;
      var nm = " " + norm(o.name);
      if (nm.indexOf(" " + t) >= 0) add(i, "name contains", 2);
    });
    G.objs.forEach(function (o, i) {
      if (o.type !== "alias") return;
      if ((" " + norm(o.name)).indexOf(" " + t) >= 0) (G.aliasOf[i] || []).forEach(function (a) { add(a, "alias \u201c" + o.name + "\u201d", 3); });
    });
    out.sort(function (a, b) { return a.pri - b.pri || G.objs[b.i].deg - G.objs[a.i].deg; });
    return out.slice(0, n);
  }
  /* Links of one object, grouped, filtered by kind set and optional link type. Sorted: strongest kind first, then score. */
  function neighbours(G, i, kinds, type) {
    return G.adj[i].filter(function (e) {
      var l = G.links[e.li]; return (!kinds || kinds[l.kind]) && (!type || l.type === type);
    }).sort(function (x, y) {
      var a = G.links[x.li], b = G.links[y.li];
      return (RANK[b.kind] - RANK[a.kind]) || ((b.score || 0) - (a.score || 0)) || (G.objs[y.to].deg - G.objs[x.to].deg);
    });
  }
  /* Shortest path (BFS). opts: hubMax (shared techniques, tools and countries with more links than this are not crossed unless an end point; actors are never hubs; null = no limit), kinds (allowed set).
     Returns {path:[{obj,via}], weakest} or null. via is the link index used to reach obj. */
  function findPath(G, a, b, opts) {
    opts = opts || {}; if (a === b) return { path: [{ obj: a, via: null }], weakest: null };
    var prev = {}, q = [a], h = 0; prev[a] = null;
    while (h < q.length) {
      var u = q[h++];
      for (var k = 0; k < G.adj[u].length; k++) {
        var e = G.adj[u][k], l = G.links[e.li], v = e.to;
        if (prev[v] !== undefined) continue;
        if (opts.kinds && !opts.kinds[l.kind]) continue;
        if (v !== b && opts.hubMax != null && G.objs[v].type !== "actor" && G.objs[v].deg > opts.hubMax) continue;
        prev[v] = { from: u, li: e.li };
        if (v === b) { q = null; break; }
        q.push(v);
      }
      if (q === null) break;
    }
    if (prev[b] === undefined) return null;
    var path = [], cur = b, weakest = "documented";
    while (cur !== null) {
      var p = prev[cur]; path.unshift({ obj: cur, via: p ? p.li : null });
      if (p && RANK[G.links[p.li].kind] < RANK[weakest]) weakest = G.links[p.li].kind;
      cur = p ? p.from : null;
    }
    return { path: path, weakest: weakest };
  }
  /* Wording for a path: never stronger than its weakest link. */
  function pathLabel(weakest) {
    if (weakest === "documented") return "Every hop is stated by a source. A chain of documented links still does not make the end points the same actor.";
    if (weakest === "reported") return "Includes reported links (a source says so; not proof).";
    if (weakest === "lead") return "Includes lead links (co-mention in an article; not attribution).";
    return "Includes inferred links (derived by us from overlap): inferred, not proof.";
  }
  var api = { build: build, search: search, neighbours: neighbours, findPath: findPath, pathLabel: pathLabel, RANK: RANK };
  if (typeof module !== "undefined" && module.exports) module.exports = api; else root.ArgosExplorer = api;
})(typeof window !== "undefined" ? window : this);
