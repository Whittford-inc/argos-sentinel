/* YARA-style rule matcher for the Argos static analyzer. Reads bytes only; never runs anything.
   Supports the common core of the YARA language so community rules can be pasted in:
     strings: text (nocase, wide, ascii, fullword), hex (?? and nibble wildcards, [n-m] jumps, (a|b) alternatives), /regex/ (i, s)
     condition: and, or, not, parentheses, $a, $a at N, $a in (x..y), #a and @a[n], any/all/none/N of them or ($a*, $b),
                filesize (KB, MB), uint8/16/32 and big-endian forms at an offset, + - * comparisons.
   Rules that need modules (pe., math., hash.), xor or base64 string modifiers, or other features are listed as "not supported" and are not run:
   a skipped rule is never reported as a clean result.
   Safety: a very slow regex cannot be interrupted inside the browser; the page runs analysis in a worker so it stays responsive. */
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory();
  else { root.ArgosAnalyzeParts = root.ArgosAnalyzeParts || {}; root.ArgosAnalyzeParts.yara = factory(); }
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";
  var MAX_HAY = 48 * 1024 * 1024, MAX_HITS = 2000;

  function stripComments(s) {
    var o = "", i = 0, n = s.length, q = "";
    while (i < n) {
      var c = s[i], d = s[i + 1];
      if (q) { o += c; if (c === "\\" && i + 1 < n) { o += s[i + 1]; i += 2; continue; } if (c === q) q = ""; i++; continue; }
      if (c === "/" && d === "/") { while (i < n && s[i] !== "\n") i++; continue; }
      if (c === "/" && d === "*") { i += 2; while (i < n && !(s[i] === "*" && s[i + 1] === "/")) i++; i += 2; o += " "; continue; }
      if (c === '"') q = '"';
      o += c; i++;
    }
    return o;
  }

  /* ---------- parsing the rule file ---------- */
  function parse(src) {
    var text = stripComments(String(src || "")), rules = [], errors = [], re = /(?:^|[\s}])((?:(?:private|global)\s+)*)rule\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?::\s*([A-Za-z0-9_\s]+?))?\s*\{/g, m;
    var imports = (text.match(/^\s*import\s+"[^"]+"/gm) || []).map(function (x) { return /"([^"]+)"/.exec(x)[1]; });
    while ((m = re.exec(text))) {
      var start = re.lastIndex, depth = 1, i = start, q = "";
      for (; i < text.length && depth > 0; i++) { var c = text[i]; if (q) { if (c === "\\") i++; else if (c === q) q = ""; continue; } if (c === '"') q = '"'; else if (c === "{") depth++; else if (c === "}") depth--; }
      if (depth) { errors.push("Rule " + m[2] + ": missing closing brace"); break; }
      var body = text.slice(start, i - 1); re.lastIndex = i - 1;
      try { rules.push(parseRule(m[2], (m[3] || "").trim().split(/\s+/).filter(Boolean), body, imports)); } catch (e) { errors.push("Rule " + m[2] + ": " + e.message); }
    }
    if (!rules.length && !errors.length && text.trim()) errors.push("No rule found. A rule looks like: rule name { strings: $a = \"text\" condition: $a }");
    return { rules: rules, errors: errors };
  }
  function section(body, name, next) {
    var rx = new RegExp("(?:^|\\s)" + name + "\\s*:", "i"), m = rx.exec(body); if (!m) return ""; var s = m.index + m[0].length, e = body.length;
    next.forEach(function (n) { var r2 = new RegExp("(?:^|\\s)" + n + "\\s*:", "i"); r2.lastIndex = 0; var mm = r2.exec(body.slice(s)); if (mm && s + mm.index < e) e = s + mm.index; });
    return body.slice(s, e);
  }
  function parseRule(name, tags, body, imports) {
    var meta = {}, strs = [], unsupported = "", metaT = section(body, "meta", ["strings", "condition"]), strT = section(body, "strings", ["meta", "condition"]), cond = section(body, "condition", ["meta", "strings"]).trim();
    if (!cond) throw new Error("no condition");
    metaT.replace(/([A-Za-z_][A-Za-z0-9_]*)\s*=\s*("(?:[^"\\]|\\.)*"|-?\d+|true|false)/g, function (_, k, v) { meta[k] = /^"/.test(v) ? v.slice(1, -1).replace(/\\(.)/g, "$1") : v === "true" ? true : v === "false" ? false : +v; return ""; });
    /* strings */
    var p = 0, s = strT;
    while (p < s.length) {
      var m = /\$([A-Za-z0-9_]*)\s*=\s*/g; m.lastIndex = p; var f = m.exec(s); if (!f) break; var id = f[1], i = m.lastIndex, kind, val, mods = [];
      if (s[i] === '"') { var j = i + 1; while (j < s.length && s[j] !== '"') { if (s[j] === "\\") j++; j++; } val = s.slice(i + 1, j); kind = "text"; i = j + 1; }
      else if (s[i] === "{") { var j2 = s.indexOf("}", i); if (j2 < 0) throw new Error("unterminated hex string $" + id); val = s.slice(i + 1, j2); kind = "hex"; i = j2 + 1; }
      else if (s[i] === "/") { var j3 = i + 1; while (j3 < s.length && s[j3] !== "/") { if (s[j3] === "\\") j3++; j3++; } val = s.slice(i + 1, j3); kind = "regex"; i = j3 + 1; var fl = /^[is]*/.exec(s.slice(i))[0]; i += fl.length; if (fl) mods.push("rx:" + fl); }
      else throw new Error("unknown string syntax at $" + id);
      var tail = /^(?:\s+(?:nocase|wide|ascii|fullword|private|xor(?:\s*\([^)]*\))?|base64(?:wide)?(?:\s*\([^)]*\))?))*/.exec(s.slice(i))[0]; i += tail.length;
      (tail.match(/nocase|wide|ascii|fullword|private|xor|base64wide|base64/g) || []).forEach(function (x) { mods.push(x); });
      if (mods.indexOf("xor") > -1 || mods.indexOf("base64") > -1 || mods.indexOf("base64wide") > -1) unsupported = "uses the xor or base64 string modifier";
      strs.push({ id: id, kind: kind, val: val, mods: mods }); p = i;
    }
    imports.forEach(function (im) { if (new RegExp("\\b" + im + "\\.").test(cond)) unsupported = unsupported || 'uses the "' + im + '" module'; });
    if (/\b(?:pe|elf|math|hash|dotnet|cuckoo|magic|time)\s*\./.test(cond) || /\b(?:entrypoint|matches|contains|icontains|startswith|endswith|for\s+(?:any|all)|\bfor\b|\bdefined\b)\b/.test(cond)) unsupported = unsupported || "uses a condition feature Argos does not support (modules, for-loops, string operators or entrypoint)";
    var r = { name: name, tags: tags, meta: meta, strings: strs, condText: cond, unsupported: unsupported || "" };
    if (!r.unsupported) { try { r.cond = parseCond(cond, strs); r.compiled = strs.map(compileString); } catch (e) { r.unsupported = e.message; } }
    return r;
  }

  /* ---------- strings to regular expressions over a latin1 view of the bytes ---------- */
  function escRe(c) { return c.replace(/[.*+?^${}()|[\]\\\/-]/g, "\\$&"); }
  function unescText(v) {
    var o = ""; for (var i = 0; i < v.length; i++) {
      var c = v[i]; if (c !== "\\") { o += c; continue; } var d = v[++i];
      if (d === "n") o += "\n"; else if (d === "t") o += "\t"; else if (d === "r") o += "\r"; else if (d === "\\") o += "\\"; else if (d === '"') o += '"';
      else if (d === "x" && /^[0-9a-fA-F]{2}/.test(v.substr(i + 1, 2))) { o += String.fromCharCode(parseInt(v.substr(i + 1, 2), 16)); i += 2; } else o += d;
    }
    return o;
  }
  function hexToRe(h) {
    var t = h.replace(/\s+/g, ""), o = "", i = 0;
    while (i < t.length) {
      var c = t[i];
      if (c === "(" || c === ")" || c === "|") { o += c; i++; continue; }
      if (c === "[") { var j = t.indexOf("]", i); if (j < 0) throw new Error("bad jump in hex string"); var jb = t.slice(i + 1, j), mm = /^(\d*)-?(\d*)$/.exec(jb); if (!mm) throw new Error("bad jump [" + jb + "]"); var lo = mm[1] || "0", hi = jb.indexOf("-") < 0 ? lo : mm[2]; o += "[\\s\\S]{" + lo + "," + hi + "}"; i = j + 1; continue; }
      var pair = t.substr(i, 2); if (pair.length < 2) throw new Error("odd hex digit count");
      if (pair === "??") o += "[\\s\\S]"; else if (pair[1] === "?") o += "[\\x" + pair[0] + "0-\\x" + pair[0] + "f]"; else if (pair[0] === "?") { var set = ""; for (var k = 0; k < 16; k++) set += "\\x" + k.toString(16) + pair[1]; o += "[" + set + "]"; }
      else if (/^[0-9a-fA-F]{2}$/.test(pair)) o += "\\x" + pair; else throw new Error("bad hex byte " + pair);
      i += 2;
    }
    return o;
  }
  function compileString(s) {
    var wide = s.mods.indexOf("wide") > -1, ascii = s.mods.indexOf("ascii") > -1 || !wide, nc = s.mods.indexOf("nocase") > -1, fw = s.mods.indexOf("fullword") > -1, alts = [], src;
    if (s.kind === "text") {
      var t = unescText(s.val); if (!t.length) throw new Error("empty string $" + s.id);
      var chars = t.split("").map(escRe);
      if (ascii) alts.push(chars.join("")); if (wide) alts.push(chars.join("\\x00") + "\\x00");
      src = alts.join("|"); if (fw) src = "(?<![A-Za-z0-9_])(?:" + src + ")(?![A-Za-z0-9_])";
      return new RegExp(alts.length > 1 || fw ? (fw ? src : "(?:" + src + ")") : src, "g" + (nc ? "i" : ""));
    }
    if (s.kind === "hex") return new RegExp(hexToRe(s.val), "g");
    var fl = ((s.mods.filter(function (x) { return /^rx:/.test(x); })[0] || "rx:").slice(3)), rx = s.val.replace(/\\\//g, "/");
    var base = wide ? rx.replace(/(\\.|\[[^\]]*\]|.)/g, function (x) { return x + "\\x00"; }) : rx;
    return new RegExp(base, "g" + (fl.indexOf("i") > -1 ? "i" : "") + (fl.indexOf("s") > -1 ? "s" : ""));
  }

  /* ---------- condition language ---------- */
  function tokenize(c) {
    var out = [], re = /\s*(?:(\$[A-Za-z0-9_]*\*?)|(#[A-Za-z0-9_]+)|(@[A-Za-z0-9_]+)|(0x[0-9a-fA-F]+|\d+(?:KB|MB)?)|([A-Za-z_][A-Za-z0-9_]*)|(==|!=|<=|>=|<<|>>|\.\.|[()<>,\[\]+\-*\/%&|^~]))/y, m, pos = 0;
    while (pos < c.length) { re.lastIndex = pos; m = re.exec(c); if (!m) { if (/^\s*$/.test(c.slice(pos))) break; throw new Error("cannot read condition near: " + c.slice(pos, pos + 20)); } pos = re.lastIndex;
      if (m[1]) out.push({ t: "str", v: m[1] }); else if (m[2]) out.push({ t: "cnt", v: m[2].slice(1) }); else if (m[3]) out.push({ t: "off", v: m[3].slice(1) });
      else if (m[4]) { var v = m[4], mul = 1; if (/KB$/.test(v)) { mul = 1024; v = v.slice(0, -2); } else if (/MB$/.test(v)) { mul = 1048576; v = v.slice(0, -2); } out.push({ t: "num", v: (/^0x/i.test(v) ? parseInt(v, 16) : parseInt(v, 10)) * mul }); }
      else if (m[5]) out.push({ t: "id", v: m[5] }); else out.push({ t: "op", v: m[6] }); }
    return out;
  }
  function parseCond(text, strs) {
    var tk = tokenize(text), p = 0, ids = {}; strs.forEach(function (s) { ids[s.id] = 1; });
    function peek() { return tk[p]; } function eat(t, v) { var x = tk[p]; if (x && x.t === t && (v == null || x.v === v)) { p++; return x; } return null; }
    function need(t, v) { var x = eat(t, v); if (!x) throw new Error("condition: expected " + (v || t)); return x; }
    function isKw(v) { var x = peek(); return x && x.t === "id" && x.v === v; }
    function setOf() {
      if (eat("id", "them")) return { all: true };
      need("op", "("); var items = []; do { var s = need("str").v; items.push(s); } while (eat("op", ","));
      need("op", ")"); return { items: items };
    }
    function expr() { var l = andE(); while (isKw("or")) { p++; var r = andE(); l = (function (a, b) { return function (c) { return a(c) || b(c) ? 1 : 0; }; })(l, r); } return l; }
    function andE() { var l = notE(); while (isKw("and")) { p++; var r = notE(); l = (function (a, b) { return function (c) { return a(c) && b(c) ? 1 : 0; }; })(l, r); } return l; }
    function notE() { if (isKw("not")) { p++; var e = notE(); return function (c) { return e(c) ? 0 : 1; }; } return cmpE(); }
    function cmpE() {
      var l = addE(), x = peek();
      if (x && x.t === "op" && /^(?:==|!=|<=|>=|<|>)$/.test(x.v)) { p++; var r = addE(), op = x.v; return function (c) { var a = l(c), b = r(c); return (op === "==" ? a === b : op === "!=" ? a !== b : op === "<=" ? a <= b : op === ">=" ? a >= b : op === "<" ? a < b : a > b) ? 1 : 0; }; }
      return l;
    }
    function addE() { var l = mulE(); for (;;) { var x = peek(); if (x && x.t === "op" && (x.v === "+" || x.v === "-" || x.v === "|" || x.v === "^")) { p++; var r = mulE(), op = x.v; l = (function (a, b, o) { return function (c) { var u = a(c), v = b(c); return o === "+" ? u + v : o === "-" ? u - v : o === "|" ? (u | v) >>> 0 : (u ^ v) >>> 0; }; })(l, r, op); } else return l; } }
    function mulE() { var l = prim(); for (;;) { var x = peek(); if (x && x.t === "op" && (x.v === "*" || x.v === "/" || x.v === "%" || x.v === "&" || x.v === "<<" || x.v === ">>")) { p++; var r = prim(), op = x.v; l = (function (a, b, o) { return function (c) { var u = a(c), v = b(c); return o === "*" ? u * v : o === "/" ? (v ? Math.floor(u / v) : 0) : o === "%" ? (v ? u % v : 0) : o === "&" ? (u & v) >>> 0 : o === "<<" ? (u << v) >>> 0 : u >>> v; }; })(l, r, op); } else return l; } }
    function strsMatching(pat) { if (pat === "$") return strs.map(function (s) { return s.id; }); if (/\*$/.test(pat)) { var pre = pat.slice(1, -1); return strs.filter(function (s) { return s.id.indexOf(pre) === 0; }).map(function (s) { return s.id; }); } return [pat.slice(1)]; }
    function prim() {
      var x = peek(); if (!x) throw new Error("condition ends too early");
      if (x.t === "num") { p++; return function () { return x.v; }; }
      if (x.t === "op" && x.v === "(") { p++; var e = expr(); need("op", ")"); return e; }
      if (x.t === "op" && x.v === "-") { p++; var e2 = prim(); return function (c) { return -e2(c); }; }
      if (x.t === "op" && x.v === "~") { p++; var e3 = prim(); return function (c) { return (~e3(c)) >>> 0; }; }
      if (x.t === "cnt") { p++; if (!ids[x.v]) throw new Error("condition uses undefined string #" + x.v); return function (c) { return c.count(x.v); }; }
      if (x.t === "off") { p++; var idx = function () { return 1; }; if (eat("op", "[")) { var ie = expr(); need("op", "]"); idx = ie; } if (!ids[x.v]) throw new Error("condition uses undefined string @" + x.v); return function (c) { var o = c.offsets(x.v), n = idx(c); return o[n - 1] == null ? -1 : o[n - 1]; }; }
      if (x.t === "str") {
        p++; var name = x.v;
        if (isKw("at")) { p++; var at = prim(); return function (c) { return strsMatching(name).some(function (id) { return c.offsets(id).indexOf(at(c)) > -1; }) ? 1 : 0; }; }
        if (isKw("in")) { p++; need("op", "("); var a = addE(); need("op", ".."); var b = addE(); need("op", ")"); return function (c) { var lo = a(c), hi = b(c); return strsMatching(name).some(function (id) { return c.offsets(id).some(function (o) { return o >= lo && o <= hi; }); }) ? 1 : 0; }; }
        var list = strsMatching(name); list.forEach(function (id) { if (!ids[id]) throw new Error("condition uses undefined string $" + id); });
        return function (c) { return list.some(function (id) { return c.count(id) > 0; }) ? 1 : 0; };
      }
      if (x.t === "id") {
        p++; var v = x.v;
        if (v === "true") return function () { return 1; }; if (v === "false") return function () { return 0; };
        if (v === "filesize") return function (c) { return c.size; };
        var mi = /^(u?int)(8|16|32)(be)?$/.exec(v);
        if (mi) { need("op", "("); var oe = expr(); need("op", ")"); var bits = +mi[2], be = !!mi[3], sg = mi[1] === "int"; return function (c) { return c.read(oe(c), bits, be, sg); }; }
        if (v === "any" || v === "all" || v === "none") { need("id", "of"); var st = setOf(); return function (c) { var ids2 = st.all ? strs.map(function (s) { return s.id; }) : [].concat.apply([], st.items.map(strsMatching)); var hit = ids2.filter(function (id) { return c.count(id) > 0; }).length; return (v === "any" ? hit > 0 : v === "all" ? hit === ids2.length && ids2.length > 0 : hit === 0) ? 1 : 0; }; }
        throw new Error("unsupported word in condition: " + v);
      }
      throw new Error("unexpected " + x.v + " in condition");
    }
    /* "N of them" starts with a number */
    var save = p, root;
    function top() {
      var x = peek(), y = tk[p + 1];
      if (x && x.t === "num" && y && y.t === "id" && y.v === "of") { p += 2; var st = setOf(), n = x.v; return function (c) { var ids2 = st.all ? strs.map(function (s) { return s.id; }) : [].concat.apply([], st.items.map(strsMatching)); return ids2.filter(function (id) { return c.count(id) > 0; }).length >= n ? 1 : 0; }; }
      return null;
    }
    /* allow "N of" anywhere an operand is allowed by wrapping prim */
    var origPrim = prim; prim = function () { var t = top(); return t || origPrim(); };
    root = expr(); if (p < tk.length) throw new Error("condition: unexpected " + tk[p].v);
    return root;
  }

  /* ---------- scanning ---------- */
  function latin1View(u8, n) { var CH = 32768, parts = []; for (var i = 0; i < n; i += CH) parts.push(String.fromCharCode.apply(null, u8.subarray(i, Math.min(n, i + CH)))); return parts.join(""); }
  function scan(rules, u8, opts) {
    opts = opts || {}; var n = Math.min(u8.length, MAX_HAY), hay = latin1View(u8, n), hits = [], skipped = [], budget = opts.budgetMs || 8000, t0 = Date.now();
    rules.forEach(function (r) {
      if (r.unsupported) { skipped.push({ name: r.name, why: r.unsupported }); return; }
      if (Date.now() - t0 > budget) { skipped.push({ name: r.name, why: "time budget used up" }); return; }
      var cache = {};
      function run(id) {
        if (cache[id]) return cache[id]; var idx = -1; r.strings.forEach(function (s, i) { if (s.id === id) idx = i; }); var offs = [];
        if (idx >= 0) { var re = r.compiled[idx]; re.lastIndex = 0; var m; while ((m = re.exec(hay)) && offs.length < MAX_HITS) { offs.push(m.index); if (m[0].length === 0) re.lastIndex++; } }
        return (cache[id] = offs);
      }
      var ctx = { size: u8.length, count: function (id) { return run(id).length; }, offsets: function (id) { return run(id); },
        read: function (o, bits, be, sg) { var b = bits / 8; if (o < 0 || o + b > u8.length) return 0; var v = 0; if (be) for (var i = 0; i < b; i++) v = v * 256 + u8[o + i]; else for (var j = b - 1; j >= 0; j--) v = v * 256 + u8[o + j]; if (sg && v >= Math.pow(2, bits - 1)) v -= Math.pow(2, bits); return v; } };
      var ok; try { ok = r.cond(ctx); } catch (e) { skipped.push({ name: r.name, why: "error: " + e.message }); return; }
      if (ok) { var ms = []; r.strings.forEach(function (s) { var o = run(s.id); if (o.length) ms.push({ id: "$" + s.id, count: o.length, offsets: o.slice(0, 5) }); }); hits.push({ rule: r.name, tags: r.tags, meta: r.meta, matches: ms }); }
    });
    return { hits: hits, skipped: skipped, scanned: n, truncated: u8.length > n };
  }
  return { parse: parse, scan: scan, MAX_HAY: MAX_HAY };
});
