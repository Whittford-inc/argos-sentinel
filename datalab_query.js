/* Data Lab query language. Pure functions, no network, no DOM.
     word  "a phrase"  type:value        a term. Types: actor family group country cve vendor ip domain hash tag sector attack
     A = B          both objects in the SAME item (one article, report or record)
     A AND B        the two objects are RELATED: they share at least one other named object across their items, or sit in the same item
     A OR B         either
     NOT A, -A      drop every item that matches A (and for type:value, every item carrying that object or tag)
     ( ... )        grouping.   Precedence: NOT, then =, then AND, then OR.
   The page supplies an adapter: recs(term) -> items matching the term, ents(item) -> the named objects in that item.
   Everything here is deterministic and runs in the browser. */
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory();
  else root.ArgosQuery = factory();
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";
  var TYPES = { actor: ["ac", "rg"], family: ["mw"], group: ["rg", "ac"], country: ["co"], cve: ["cve"], vendor: ["vd"], ip: ["ip"], tag: ["tg"], sector: ["sc"], attack: ["tq", "ta"], domain: [], hash: [] };
  var MAXT = 12, FILTERS = { type: 1, last: 1 };
  var TEXTTYPE = { hash: /\b(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})\b/i, domain: /\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|net|org|io|ru|cn|info|biz|xyz|top|co|uk|de|fr|su|onion)\b/i };
  function wild(v) { return String(v).indexOf("*") >= 0; }
  function wildRe(v, whole) { var r = String(v).replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*+/g, "[A-Za-z0-9_.-]*"); return new RegExp(whole ? "^" + r + "$" : r, "i"); }
  function days(v) { var m = /^(\d{1,4})([dwmy])$/i.exec(String(v).trim()); if (!m) return null; return +m[1] * { d: 1, w: 7, m: 30, y: 365 }[m[2].toLowerCase()]; }
  function norm(s) { return String(s || "").toLowerCase().replace(/[^a-z0-9]+/g, ""); }

  /* ---- tokenizer ---- */
  function lex(q) {
    var out = [], i = 0, s = String(q || ""), m;
    while (i < s.length) {
      var c = s[i];
      if (/\s/.test(c)) { i++; continue; }
      if (c === "(" || c === ")") { out.push({ t: c }); i++; continue; }
      if (c === "=") { out.push({ t: "=" }); i++; continue; }
      if (c === "-" && (i === 0 || /[\s(]/.test(s[i - 1])) && i + 1 < s.length && !/\s/.test(s[i + 1])) { out.push({ t: "NOT" }); i++; continue; }
      if (c === '"') { var j = s.indexOf('"', i + 1); if (j < 0) throw new Error("A quote is not closed."); out.push({ t: "term", v: s.slice(i + 1, j) }); i = j + 1; continue; }
      m = /^[^\s()="]+/.exec(s.slice(i)); var w = m[0]; i += w.length;
      var u = w.toUpperCase();
      if (u === "AND" || u === "OR" || u === "NOT") { out.push({ t: u }); continue; }
      var kq = /^([a-z]+):$/i.exec(w);
      if (kq && TYPES[kq[1].toLowerCase()] && s[i] === '"') { var e = s.indexOf('"', i + 1); if (e < 0) throw new Error("A quote is not closed."); out.push({ t: "term", type: kq[1].toLowerCase(), v: s.slice(i + 1, e) }); i = e + 1; continue; }
      var k = /^([a-z]+):(.+)$/i.exec(w);
      if (k && FILTERS[k[1].toLowerCase()]) out.push({ t: "term", filter: k[1].toLowerCase(), v: k[2] });
      else if (k && TYPES[k[1].toLowerCase()]) out.push({ t: "term", type: k[1].toLowerCase(), v: k[2] });
      else out.push({ t: "term", v: w });
    }
    return out;
  }

  /* ---- parser: OR < AND < = < NOT ---- */
  function parse(q) {
    var T = lex(q), p = 0, n = 0;
    function peek() { return T[p]; }
    function term() { var x = T[p++]; if (++n > MAXT) throw new Error("Use at most " + MAXT + " terms."); if (x.filter === "type" && !TYPES[String(x.v).toLowerCase()]) throw new Error("type: needs one of " + Object.keys(TYPES).join(", ") + ".");
      if (x.filter === "last" && days(x.v) == null) throw new Error("last: needs a number and d, w, m or y, for example last:30d.");
      return { op: "term", type: x.type || null, filter: x.filter || null, v: x.v }; }
    function unary() {
      var x = peek(); if (!x) throw new Error("The query ends where a term is expected.");
      if (x.t === "NOT") { p++; if (!peek()) throw new Error("NOT needs a term after it."); return { op: "not", a: unary() }; }
      if (x.t === "(") { p++; var e = orx(); if (!peek() || peek().t !== ")") throw new Error("A bracket is not closed."); p++; return e; }
      if (x.t === "term") return term();
      throw new Error(x.t === ")" ? "A closing bracket has no opening one." : x.t + " needs a term before it.");
    }
    function same() { var a = unary(); while (peek() && peek().t === "=") { p++; a = { op: "same", a: a, b: unary() }; } return a; }
    function andx() { var a = same(); while (peek() && (peek().t === "AND" || peek().t === "NOT" || (peek().t === "term" && (peek().filter || (a.filterOnly || (a.op === "term" && a.filter)))))) { if (peek().t === "AND") { p++; a = { op: "rel", a: a, b: same() }; } else { var fo = a.filterOnly || (a.op === "term" && !!a.filter); a = { op: "same", a: a, b: unary() }; a.filterOnly = fo && !!(a.b.filterOnly || (a.b.op === "term" && a.b.filter)); } } return a; }
    function orx() { var a = andx(); while (peek() && peek().t === "OR") { p++; a = { op: "or", a: a, b: andx() }; } return a; }
    if (!T.length) throw new Error("Type a query.");
    var tree = orx(); if (p < T.length) { var x = T[p]; throw new Error(x.t === ")" ? "A closing bracket has no opening one." : "Unexpected " + (x.v || x.t) + ". Join terms with AND, = or OR."); }
    return tree;
  }

  /* does the text look like a query rather than plain words? */
  function isQuery(q) {
    var s = String(q || ""); if (!s.trim()) return false;
    if (/(^|\s)(AND|OR|NOT)(\s|$)/.test(s)) return true;
    if (/(^|[\s(])-\S/.test(s) && !/^-?\d/.test(s.trim())) return true;
    if (/\s=\s|^=|=$/.test(s) || /[()]/.test(s) && /\s/.test(s)) return true;
    return /(^|\s)(actor|family|group|country|cve|vendor|ip|domain|hash|tag|sector|attack|type|last):\S/i.test(s) || /(^|\s)\S*\*/.test(s) && /(^|\s)[a-z]+:\S/i.test(s);
  }

  /* ---- evaluator ---- */
  function entMatch(ent, term) {
    var tp = TYPES[term.type]; if (!tp || !tp.length) return false;
    var kt = String(ent.k || "").split(":")[0]; if (tp.indexOf(kt) < 0) return false;
    if (wild(term.v)) return wildRe(term.v, true).test(String(ent.l));
    var a = norm(ent.l), b = norm(term.v); return !!b && (a === b || (b.length >= 3 && a.indexOf(b) >= 0));
  }
  function hasTerm(A, rec, term) { var es = A.ents(rec) || []; for (var i = 0; i < es.length; i++) if (entMatch(es[i], term)) return true; return false; }
  function leaf(A, term) {
    var out = {}, list = A.recs(term) || [];
    list.forEach(function (r) {
      if (term.type && TYPES[term.type].length && !hasTerm(A, r, term)) return;
      if (term.type && !TYPES[term.type].length && TEXTTYPE[term.type] && !TEXTTYPE[term.type].test(r.x || "")) return;
      out[A.id(r)] = r;
    });
    return { set: out, via: {}, terms: [term] };
  }
  function keys(o) { return Object.keys(o); }
  function ev(n, A, note) {
    if (n.op === "term") return leaf(A, n);
    if (n.op === "not") throw new Error("NOT needs something before it, for example: ransomware NOT country:US");
    if (n.op === "or") { var a = ev(n.a, A, note), b = ev(n.b, A, note), s = {}, via = {}; [a, b].forEach(function (x) { keys(x.set).forEach(function (k) { s[k] = x.set[k]; if (x.via[k]) via[k] = x.via[k]; }); }); return { set: s, via: via, terms: a.terms.concat(b.terms) }; }
    if (n.op === "same" || n.op === "rel") {
      var neg = [], pos = [];
      (function split(x) { if (x.op === n.op) { split(x.a); split(x.b); } else (x.op === "not" ? neg : pos).push(x); })(n);
      var L = pos.map(function (x) { return ev(x, A, note); });
      var res = n.op === "same" ? same(L) : rel(L, A);
      return res;
    }
    throw new Error("Unknown operator.");
  }
  function same(L) {
    var s = {}; keys(L[0].set).forEach(function (k) { if (L.every(function (x) { return x.set[k]; })) s[k] = L[0].set[k]; });
    return { set: s, via: {}, terms: [].concat.apply([], L.map(function (x) { return x.terms; })) };
  }
  function rel(L, A) {
    var terms = [].concat.apply([], L.map(function (x) { return x.terms; })), own = {};
    terms.forEach(function (t) { own[norm(t.v)] = 1; });
    var E = L.map(function (x) { var m = {}; keys(x.set).forEach(function (k) { (A.ents(x.set[k]) || []).forEach(function (e) { if (own[norm(e.l)] || /^(it|hub|q|st)$/.test(String(e.k).split(":")[0])) return; (m[e.k] = m[e.k] || { l: e.l, k: e.k, n: 0 }).n++; }); }); return m; });
    var bridge = {}; keys(E[0]).forEach(function (k) { if (E.every(function (m) { return m[k]; })) bridge[k] = { l: E[0][k].l, n: E.reduce(function (a, m) { return a + m[k].n; }, 0) }; });
    var s = {}, via = {}, direct = same(L).set;
    keys(direct).forEach(function (k) { s[k] = direct[k]; via[k] = ["same item"]; });
    L.forEach(function (x) { keys(x.set).forEach(function (k) { var hit = (A.ents(x.set[k]) || []).filter(function (e) { return bridge[e.k]; }).map(function (e) { return e.l; }); if (hit.length) { s[k] = x.set[k]; via[k] = (via[k] || []).concat(hit.filter(function (h) { return (via[k] || []).indexOf(h) < 0; })); } }); });
    return { set: s, via: via, terms: terms, bridge: keys(bridge).map(function (k) { return { k: k, l: bridge[k].l, n: bridge[k].n }; }).sort(function (a, b) { return b.n - a.n; }) };
  }
  /* Run a parsed query. A = {recs(term), ents(rec), id(rec)}.  Returns {items:[{rec,via}], bridge:[], drops:[], terms:[]} */
  function run(q, A) {
    var tree = typeof q === "string" ? parse(q) : q, drops = [], filt = [];
    // pull NOT terms out of the AND/=/OR spine: they apply to the whole result, so "x NOT y" and "x -y" both work
    function strip(n) {
      if (n.op === "not") { drops.push(n.a); return null; }
      if (n.op === "term") { if (n.filter) { filt.push(n); return null; } return n; }
      var a = strip(n.a), b = strip(n.b);
      if (!a) return b; if (!b) return a; return { op: n.op, a: a, b: b };
    }
    var core = strip(tree);
    if (!core) throw new Error("A query needs at least one search term, not only NOT, type: or last: filters.");
    var res = ev(core, A), set = res.set;
    drops.forEach(function (d) {
      var dr = ev(d, A); var ids = dr.set;
      keys(set).forEach(function (k) {
        if (ids[k]) { delete set[k]; return; }
        (function walk(x) { if (x.op === "term") { if (x.type && set[k] && hasTerm(A, set[k], x)) delete set[k]; } else { walk(x.a); if (x.b) walk(x.b); } })(d);
      });
    });
    var skipped = 0;
    filt.forEach(function (f) {
      keys(set).forEach(function (k) {
        var r = set[k], keep = true;
        if (f.filter === "type") { var tp = f.v.toLowerCase(), es = A.ents(r) || []; keep = TYPES[tp].length ? es.some(function (e) { return TYPES[tp].indexOf(String(e.k).split(":")[0]) >= 0; }) : TEXTTYPE[tp].test(r.x || ""); }
        else { var t = Date.parse(r.d), now = A.now ? A.now() : Date.now(); if (!(t > 0)) { keep = false; skipped++; } else keep = now - t <= days(f.v) * 864e5 && t <= now + 864e5; }
        if (!keep) delete set[k];
      });
    });
    return { undated: skipped, filters: filt.map(show), items: keys(set).map(function (k) { return { rec: set[k], via: res.via[k] || [] }; }), bridge: res.bridge || [], drops: drops.map(show), terms: res.terms.map(show) };
  }
  function show(n) { if (n.op === "term") return (n.filter ? n.filter + ":" : n.type ? n.type + ":" : "") + n.v; return (n.op === "not" ? "NOT " : "") + (n.a ? show(n.a) : ""); }
  function explain(tree) {
    var t = typeof tree === "string" ? parse(tree) : tree, fl = [];
    (function drop(n) { if (n.op === "term" || n.op === "not") return n; var a = drop(n.a), b = drop(n.b); n.a = a; n.b = b; return n; });
    function cut(n) { if (n.op === "term") { if (n.filter) { fl.push(n); return null; } return n; } if (n.op === "not") { var x = cut(n.a); return x ? { op: "not", a: x } : null; } var a = cut(n.a), b = cut(n.b); return !a ? b : !b ? a : { op: n.op, a: a, b: b }; }
    t = cut(t) || t;
    function fs() { return fl.length ? ", limited to " + fl.map(function (x) { return x.filter === "type" ? "items with " + x.v : "the last " + x.v; }).join(" and ") : ""; }
    function f(n) { if (n.op === "term") return n.filter === "type" ? "of type " + n.v : n.filter === "last" ? "from the last " + n.v : (n.type ? n.type + " " : "") + '"' + n.v + '"'; if (n.op === "not") return "not " + f(n.a);
      if (n.b && n.b.op === "not") return "(" + f(n.a) + " " + f(n.b) + ")"; var w = { same: "in the same item as", rel: "related to", or: "or" }[n.op]; return "(" + f(n.a) + " " + w + " " + f(n.b) + ")"; }
    return f(t) + fs();
  }
  /* text of the query with term number i removed, plus the operator beside it */
  function toText(T) { return T.map(function (x) { return x.t === "term" ? (x.filter ? x.filter + ":" : x.type ? x.type + ":" : "") + (/[\s()="]/.test(x.v) ? '"' + x.v + '"' : x.v) : x.t === "NOT" ? "NOT" : x.t; }).join(" "); }
  function without(q, i) {
    var T = lex(q), c = -1, at = -1; T.forEach(function (x, j) { if (x.t === "term" && ++c === i) at = j; }); if (at < 0) return q;
    var a = at, b = at + 1;
    if (a > 0 && T[a - 1].t === "NOT") a--; else if (a > 0 && /^(AND|OR|=)$/.test(T[a - 1].t)) a--; else if (T[b] && /^(AND|OR|=)$/.test(T[b].t)) b++;
    T.splice(a, b - a); return toText(T);
  }
  return { wildRe: wildRe, wild: wild, days: days, without: without, toText: toText, parse: parse, isQuery: isQuery, run: run, explain: explain, lex: lex, TYPES: TYPES };
});
