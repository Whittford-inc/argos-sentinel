/* Argos Sentinel: Data Lab link fidelity.
   Pure functions used by datalab_search.js (and mirrored for the builders in argos_entities.py):
   1. whole-word matching            5. publisher counting and Unicode-safe de-duplication
   2. entity checks (IPs, one-word aliases)  6. wording-based link types with direction and denial
   3. one identity per entity (canon + registry)  7. measured precision per confidence band
   4. association tests against the whole corpus (G-squared, false-discovery control)  8. weekly counts per link
   No network use, no dependencies. Works in the browser (window.AF) and in Node (module.exports) for tests. */
(function (root) {
  "use strict";
  var AF = {};
  function esc(s) { return String(s).replace(/[.*+?^${}()|[\]\\]/g, "\\$&"); }
  AF.esc = esc;

  /* ---------- 1. Matching: a search word must match a whole word ---------- */
  /* Identifiers (IPs, CVE fragments, hashes, domains, T-codes) may be matched as a prefix, because people paste parts of them. */
  AF.isIdent = function (t) { return /\d/.test(t) && /[.:\/@_-]/.test(t); };
  function complete(t) { return /^(?:\d{1,3}\.){3}\d{1,3}$/.test(t) || /^cve-\d{4}-\d{4,}$/i.test(t) || /^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$/i.test(t); }
  AF.tokRe = function (tok, alts, caseSensitive) {
    var list = (alts && alts.length ? alts : [tok]).map(esc).join("|");
    /* a name may carry a short number ("lockbit5", "apt28" for "apt") and a plural or possessive ending */
    var tail = !AF.isIdent(tok) ? "\\d{0,4}(?:'s|\u2019s|s|es)?(?![\\p{L}\\p{N}])" : complete(tok) ? "(?![\\p{L}\\p{N}]|\\.\\d)" : "";
    return new RegExp("(?:^|[^\\p{L}\\p{N}])(?:" + list + ")" + tail, caseSensitive ? "u" : "iu");
  };
  /* toks: lower-case tokens. raw: the same tokens as typed (optional). altsOf(tok) -> other spellings that count as the same word. */
  AF.matcher = function (toks, raw, altsOf) {
    var parts = toks.map(function (t, i) {
      var alts = (altsOf && altsOf(t)) || [t];
      var r = raw && raw[i], upper = r && /^[A-Z]{2,5}$/.test(r);   // typed in capitals: US, UK, ICE, WHO. Match the capitals only.
      return { t: t, alts: alts, re: AF.tokRe(t, alts, false), up: upper ? AF.tokRe(r, [r], true) : null };
    });
    function one(p, low, rawText) {
      if (p.up && rawText != null) return p.up.test(rawText);
      for (var j = 0, hit = false; j < p.alts.length && !hit; j++) hit = low.indexOf(p.alts[j]) > -1;
      return hit && p.re.test(low);
    }
    return {
      n: parts.length,
      caps: parts.some(function (p) { return !!p.up; }),
      count: function (low, rawText) { var n = 0; for (var i = 0; i < parts.length; i++) if (one(parts[i], low, rawText)) n++; return n; },
      score: function (title, body, rawTitle, rawBody) { var s = 0; for (var i = 0; i < parts.length; i++) { if (one(parts[i], title, rawTitle)) s += 3; if (one(parts[i], body, rawBody)) s += 1; } return s; }
    };
  };

  /* ---------- 5. De-duplication and publishers ---------- */
  /* Keeps letters and digits of every script, so two alerts that differ only by a place name in Cyrillic stay two items. */
  AF.dupKey = function (title, url) {
    var t = String(title || "").normalize("NFKC").toLowerCase().replace(/[^\p{L}\p{N}]+/gu, " ").trim().slice(0, 90);
    return t || String(url || "");
  };
  var SLD = { co: 1, com: 1, org: 1, net: 1, gov: 1, ac: 1, edu: 1, or: 1, ne: 1, go: 1 };
  /* The publisher of a record: the site's registrable domain when it links out, otherwise the Argos feed it came from. */
  AF.pub = function (r) {
    var u = String((r && r.u) || ""), m = /^https?:\/\/([^\/?#:]+)/i.exec(u);
    if (!m) return "feed:" + String((r && r.g) || "");
    var h = m[1].toLowerCase().replace(/^www\d?\./, "").split(".");
    if (h.length <= 2) return h.join(".");
    var n = (h[h.length - 1].length === 2 && SLD[h[h.length - 2]]) ? 3 : 2;
    return h.slice(-n).join(".");
  };
  AF.pubCount = function (recs) { var s = {}; recs.forEach(function (r) { if (r) s[AF.pub(r)] = 1; }); return Object.keys(s).length; };

  /* ---------- 8. Weekly counts ---------- */
  AF.weekOf = function (d) {
    var t = Date.parse(d); if (!t) return "";
    var x = new Date(t), dow = (x.getUTCDay() + 6) % 7; x.setUTCDate(x.getUTCDate() - dow);
    return x.toISOString().slice(0, 10);
  };
  AF.weekly = function (recs) {
    var wk = {}, seen = {};
    recs.forEach(function (r) { if (!r || !r.d) return; var k = AF.dupKey(r.t, r.u); if (seen[k]) return; seen[k] = 1; var w = AF.weekOf(r.d); if (w) wk[w] = (wk[w] || 0) + 1; });
    return wk;
  };
  AF.spark = function (wk, weeks) {
    var ks = Object.keys(wk).sort(); if (!ks.length) return "";
    weeks = weeks || 12; var end = Date.parse(ks[ks.length - 1]), out = [], mx = 1, i;
    for (i = weeks - 1; i >= 0; i--) { var k = new Date(end - i * 7 * 864e5).toISOString().slice(0, 10), v = wk[k] || 0; out.push([k, v]); if (v > mx) mx = v; }
    var w = 8, h = 26;
    return '<svg class="sx-spark" viewBox="0 0 ' + (weeks * w) + " " + h + '" width="' + (weeks * w) + '" height="' + h + '" role="img" aria-label="Items per week, last ' + weeks + ' weeks, most recent on the right">' +
      out.map(function (o, j) { var bh = o[1] ? Math.max(2, Math.round(o[1] / mx * (h - 2))) : 1; return '<rect x="' + (j * w + 1) + '" y="' + (h - bh) + '" width="' + (w - 2) + '" height="' + bh + '"' + (o[1] ? "" : ' class="z"') + "><title>Week of " + o[0] + ": " + o[1] + "</title></rect>"; }).join("") + "</svg>";
  };

  /* ---------- 3. One identity per entity ---------- */
  var VARIANT = { lockbitblack: "lockbit", lockbitgreen: "lockbit", lockbitsupp: "lockbit", lockbit2: "lockbit", lockbit3: "lockbit", lockbit4: "lockbit", lockbit5: "lockbit", blackcatalphv: "blackcat", alphv: "blackcat", alphvblackcat: "blackcat", incransom: "inc" };
  var TAIL_ORG = /\s+(?:group|team|gang)$/;
  var TAIL_KIND = /\s+(?:ransomware|malware|stealer|loader|botnet|trojan|backdoor|rat)$/;
  var TAIL_GLUE = /^(.{4,}?)(?:ransomware|stealer|loader)$/;
  var TAIL_GLUE_ORG = /^(.{6,}?)(?:group|team)$/;
  var CORP = /,?\s+(?:inc|corp|corporation|ltd|llc|gmbh|co)\.?$/;
  /* The same rules are implemented in argos_entities.py; entity_canon_tests.json checks that both agree. */
  function strip(name, words) {
    var s = String(name == null ? "" : name).normalize("NFKC").toLowerCase().replace(/[\u2010-\u2015]/g, "-").replace(/\s+/g, " ").trim();
    s = s.replace(/\s*\([^)]*\)\s*$/, "");                                  // trailing "(HPE)"
    function ver(x) { return x.replace(/[\s_-]+v?\d{1,2}(?:\.\d+)+(?=[\s_-]|$)/g, "").replace(/[\s_.-]+v\d+$/, "").replace(/\s+\d(?:\.\d)?$/, "").replace(CORP, "").trim(); }   // "3.0" anywhere, ".v2", " 3", ", Inc."
    function cut(x, re) { var m = re.exec(x); return m && x.length - m[0].length >= 3 ? x.slice(0, x.length - m[0].length) : x; }
    s = ver(s);
    if (words) {
      /* at most one organisation word and one kind word: "Akira Ransomware Group" -> akira, "Silent Ransom Group" -> silent ransom, "INC Ransom" -> inc */
      var s0 = s; s = ver(cut(s, TAIL_ORG)); s = ver(cut(s, TAIL_KIND));
      if (s === s0 && /^\S+\s+ransom$/.test(s)) s = s.replace(/\s+ransom$/, "");
    }
    var q = s.replace(/[^\p{L}\p{N}]+/gu, "");
    if (words) { var g = TAIL_GLUE_ORG.exec(q); if (g) q = g[1]; g = TAIL_GLUE.exec(q); if (g) q = g[1]; }
    return q || s;
  }
  /* strict: versions and spacing removed, type words kept ("medusaransomware"). loose: type words removed too ("medusa"). */
  AF.strict = function (name) { return strip(name, false); };
  AF.canon = function (name, t) {
    var st = strip(name, false);
    if (t === "mw" && AF.cur && AF.cur.over[st]) return AF.cur.over[st];
    var q = strip(name, true);
    return VARIANT[q] || q;
  };
  /* leak-site names that ATT&CK tracks as a group of the same name */
  var RANSOM_OPS = { play: 1, inc: 1, medusa: 1, bianlian: 1, blackbasta: 1, rhysida: 1, akira: 1, qilin: 1, royal: 1, blacksuit: 1, lockbit: 1, ragnarlocker: 1, cuba: 1, avoslocker: 1, vicesociety: 1, daixin: 1, moneymessage: 1, embargo: 1, ransomhub: 1, hive: 1, conti: 1 };
  var KEYED = { ac: 1, mw: 1, rg: 1, vd: 1, lm: 1 };
  /* BLOCK LIST: names that are also everyday words, so a match in free text is almost always a false name.
     Each entry is a typed key (type:canonical name) and a note. Matches for these keys are dropped when entities are read out of text
     (AF.resolve) and no tagged-indicator card is built for them from a search word (AF.blocked). A direct search for the name still works.
     A value of 0 blocks the key everywhere (text matches, ATT&CK and KEV links and the final graph, except when it is the search itself).
     A value that is a data-group name (for example "Ransomware claims") would still accept the key from records of that group.
     To add or remove one: edit this table, nothing else. Added 2026-12-18 after the 30-query duplicate QA. */
  var BLOCK = {
    "rg:inc": 0,                     // "Inc" is the end of every company name (the INC Ransom group is still found by searching its other names)
    "rg:azur": 0,                    // short for Azure / French "azur"
    "rg:eclipse": 0,                 // IDE, solar eclipse
    "rg:tempest": 0,                 // storm, TEMPEST emissions standard
    "mw:net": 0,                     // ATT&CK software "Net" (net.exe) vs the word "net"
    "mw:tor": 0,                     // the Tor network, "Tor" as a name
    "ac:cobalt": 0,                  // the element, Cobalt Strike is a different thing (tool)
    "ac:silence": 0,                 // the common word
    "lm:chaos": 0,                   // model-tagged "chaos"
    "vd:android": 0,                 // an operating system, not a company
    "vd:linux": 0                    // an operating system, not a company
  };
  AF.BLOCK = BLOCK;
  AF.blocked = function (name) { var c = AF.canon(name); return ["rg", "mw", "ac", "lm", "vd"].some(function (t) { return Object.prototype.hasOwnProperty.call(BLOCK, t + ":" + c) && !BLOCK[t + ":" + c]; }); };
  AF.cur = null;                                                              // the registry in use
  AF.key = function (t, name) { var k = t + ":" + (KEYED[t] ? AF.canon(name, t) : String(name).toLowerCase()); return (AF.cur && AF.cur.same[k]) || k; };
  function dispBase(n) { return String(n).replace(/[\s_-]+v?\d{1,2}(?:\.\d+)+$/, "").replace(/\s+\d(?:\.\d)?$/, ""); }
  /* Built from ATT&CK (groups, software, aliases), the ransomware and malware feeds and KEV vendors. */
  AF.registry = function (D) {
    var AL = D && D.al, key = AL || D;
    if (key && key._afReg) { AF.cur = key._afReg; return AF.cur; }
    var reg = { same: {}, g: {}, s: {}, label: {}, amb: {}, over: {}, n: 0 };
    AF.cur = reg;
    /* two ATT&CK software entries that differ by more than a version (MEDUSA, a botnet, and Medusa Ransomware) must not merge */
    if (AL && AL.soft) { var byLoose = {}; AL.soft.forEach(function (s) { var l = strip(s.n, true), st = strip(s.n, false); (byLoose[l] = byLoose[l] || {})[st] = 1; }); Object.keys(byLoose).forEach(function (l) { var sts = Object.keys(byLoose[l]); if (sts.length > 1) sts.forEach(function (st) { reg.over[st] = st; }); }); }
    function lab(k, l, strong) { if (strong || !reg.label[k]) reg.label[k] = l; }
    if (AL && AL.groups) AL.groups.forEach(function (g) { var k = "ac:" + AF.canon(g.n); reg.g[k] = g; lab(k, g.n, true); });
    if (AL && AL.soft) AL.soft.forEach(function (s) { var k = "mw:" + AF.canon(s.n, "mw"); (reg.s[k] = reg.s[k] || []).push(s); lab(k, reg.s[k].length > 1 ? dispBase(s.n) : s.n, reg.s[k].length > 1); });
    var feeds = (D && D.feeds && D.feeds.feeds) || {}, rgs = {};
    ((feeds.ransomware && feeds.ransomware.items) || []).forEach(function (i) { if (i.g) rgs[AF.canon(i.g)] = rgs[AF.canon(i.g)] || i.g; });
    ["threatfox", "bazaar"].forEach(function (f) { ((feeds[f] && feeds[f].items) || []).forEach(function (i) { var g = String(i.g || "").trim(); if (g) lab("mw:" + AF.canon(g, "mw"), g); }); });
    ((D && D.kev && D.kev.vulnerabilities) || []).forEach(function (v) { if (v.vendorProject) lab("vd:" + AF.canon(v.vendorProject), v.vendorProject); });
    Object.keys(rgs).forEach(function (c) {
      var kr = "rg:" + c, km = "mw:" + c, ka = "ac:" + c; lab(kr, rgs[c]);
      if (reg.s["mw:" + c + "ransomware"]) km = "mw:" + c + "ransomware";                    // kept apart from a namesake above
      if (reg.s[km] && (km !== "mw:" + c || !reg.over[c])) { reg.same[km] = kr; reg.s[kr] = reg.s[km]; if (reg.label[km]) reg.label[kr] = reg.label[km]; }   // the leak-site brand and its ransomware family are one operation, shown under the reference spelling
      var g = reg.g[ka];
      if (g) {
        var selfNamed = RANSOM_OPS[c] || (g.s || []).some(function (sn) { var x = strip(sn, true); return x === c; });
        if (selfNamed) { reg.same[ka] = kr; reg.g[kr] = g; lab(kr, g.n, true); } else reg.amb[c] = 1;   // same name, no documented tie: keep apart
      }
    });
    /* One name, one object. The same name held under two types (a vendor and its tool, an actor and a leak-site brand of the same name)
       becomes one node: vendor first, then tool, actor, leak-site brand. A vendor whose name is the first words of a longer vendor name
       ("Meta" and "Meta Platforms") joins the longer one. */
    (function () {
      var PREC = { vd: 0, mw: 1, ac: 2, rg: 3 };
      function root(k) { var n = 0; while (reg.same[k] && n++ < 8) k = reg.same[k]; return k; }
      function toks(x) { return String(x).toLowerCase().split(/[^a-z0-9]+/).filter(Boolean); }
      var vds = Object.keys(reg.label).filter(function (k) { return k.indexOf("vd:") === 0; });
      vds.forEach(function (a) {
        var ta = toks(reg.label[a]); if (!ta.length || ta.join("").length < 4) return;
        vds.forEach(function (b) { if (a === b || reg.same[a]) return; var tb = toks(reg.label[b]); if (tb.length > ta.length && ta.every(function (x, i) { return tb[i] === x; })) reg.same[a] = b; });
      });
      var all = {}; Object.keys(reg.label).forEach(function (k) { all[k] = 1; }); Object.keys(reg.same).forEach(function (k) { all[k] = 1; });
      var groups = {};
      Object.keys(all).forEach(function (k) { var t = k.split(":")[0]; if (!(t in PREC)) return; var r = root(k), c = r.slice(r.indexOf(":") + 1); (groups[c] = groups[c] || {})[r] = 1; });
      Object.keys(groups).forEach(function (c) {
        var rs = Object.keys(groups[c]); if (rs.length < 2) return;
        rs.sort(function (x, y) { return PREC[x.split(":")[0]] - PREC[y.split(":")[0]]; });
        var W = rs[0]; delete reg.amb[c];
        rs.slice(1).forEach(function (L) {
          Object.keys(all).forEach(function (x) { if (x !== W && root(x) === L) reg.same[x] = W; });
          reg.same[L] = W; if (!reg.g[W] && reg.g[L]) reg.g[W] = reg.g[L]; if (!reg.s[W] && reg.s[L]) reg.s[W] = reg.s[L];
        });
      });
    })();
    reg.n = Object.keys(reg.label).length;
    if (key) key._afReg = reg;
    AF.cur = reg; return reg;
  };

  /* ---------- 2. Entity checks ---------- */
  var VER_BEFORE = /(?:versions?|v|before|prior to|through|thru|up to|firmware|release[sd]?|build|update|patch(?:ed)? (?:in|to)|fixed in|<=?|>=?)\s*$/i;
  AF.validIp = function (ip, text, at) {
    var o = ip.split("."); if (o.length !== 4) return false;
    for (var i = 0; i < 4; i++) { if (!/^\d{1,3}$/.test(o[i]) || +o[i] > 255 || (o[i].length > 1 && o[i][0] === "0")) return false; }
    if (+o[0] === 0) return false;
    if (text != null && at != null) {
      if (VER_BEFORE.test(text.slice(Math.max(0, at - 28), at))) return false;
      if (/^[.\d]/.test(text.slice(at + ip.length, at + ip.length + 1))) return false;      // longer dotted number
    }
    return true;
  };
  var CTX = /\b(?:apt|threat (?:actor|group)s?|hack(?:er|ers|ing|ed)?|espionage|malware|ransomware|cyber\w*|backdoor|phishing|botnet|trojan|spyware|infostealer|stealer|c2|command[- ]and[- ]control|data breach|leak[- ]site|extortion|zero[- ]day|vulnerabilit\w+|cve-\d{4})\b/i;
  var RANSOM = /\b(?:ransom\w*|leak[- ]site|data leak|extortion|double[- ]extortion|encrypt(?:ed|s|ing)|victims?)\b/i;
  var CYBG = /ransomware|security news|threat|exploited|threatfox|malwarebazaar|indicators|ioc|nvd|github advisories|ics|advisor|stories|actors|c2|attack|research papers/i;
  var EVERYDAY = /^(?:pear|aurora|everest|genesis|shard|vortex|interlock|inception|royal|cuba|hive|space|bears|chaos|dragon|global|brain|frag|fog|abyss|trinity|underground|embargo|nitrogen|termite|kraken|orca|nova|cactus|meow|morpheus|play|lynx|cloak|hunters|mind|safe|payload|wallstreet|redwire|booba|kotik|orova|gorgona)$/i;
  AF.everyday = function (s) { return EVERYDAY.test(String(s || "").trim()); };
  /* A search that is exactly the name of one known thing ("microsoft", "lockbit 3.0", "akira") is that thing, not a loose word. */
  AF.entityOf = function (q) {
    var reg = AF.cur; q = String(q || "").trim(); if (!reg || q.length < 3 || /["]/.test(q) || AF.everyday(q)) return null;
    for (var i = 0, T = ["rg", "mw", "vd", "ac"]; i < T.length; i++) { var k = AF.key(T[i], q); if (reg.label[k] && k.split(":")[1].length >= 3) return { k: k, l: reg.label[k] }; }
    /* the search is the first words of exactly one known name ("Palo Alto" for Palo Alto Networks) */
    var qt = q.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean), hit = {}, nh = 0;
    if (qt.length && (qt.length > 1 || qt[0].length >= 5)) Object.keys(reg.label).forEach(function (k) {
      var t = k.split(":")[0]; if (!/^(vd|ac|mw|rg)$/.test(t)) return;
      var tk = String(reg.label[k]).toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
      if (tk.length > qt.length && qt.every(function (x, j) { return tk[j] === x; })) { var r = reg.same[k] || k; if (!hit[r]) { hit[r] = 1; nh++; } }
    });
    if (nh === 1) { var rk = Object.keys(hit)[0]; return { k: rk, l: reg.label[rk] || q }; }
    return null;
  };
  AF.oneWord = function (s) { return /^[A-Z][a-z]{2,11}$/.test(s); };
  /* Called at the end of entity extraction for one record. set: {key: {k,l,m,x}} where m is the matched text and x the extractor. */
  AF.resolve = function (set, rec, D) {
    var reg = AF.registry(D), text = String((rec && rec.x) || ""), grp = String((rec && rec.g) || ""), out = {};
    var cyber = CYBG.test(grp), ctx = cyber || CTX.test(text), ransomCtx = grp === "Ransomware claims" || RANSOM.test(text);
    Object.keys(set).forEach(function (k0) {
      var o = set[k0], t = k0.split(":")[0];
      if (t === "ip") { if (!o.ok) { var at = text.indexOf(o.l); if (!AF.validIp(o.l, text, at < 0 ? null : at)) return; } out[k0] = o; return; }
      if (!KEYED[t]) { out[k0] = o; return; }
      /* a one-word alias (Pioneer, Mirage, Equation) is only an actor or tool when the text is about that kind of thing */
      if ((t === "ac" || t === "mw") && o.m && AF.oneWord(o.m) && !ctx) return;
      /* a one-word leak-site brand needs cyber wording around it; one that is also an everyday word (Pear, Aurora, Everest) needs ransomware wording */
      if (t === "rg" && o.m && !/[\d\s]/.test(o.m) && !(EVERYDAY.test(o.m) ? ransomCtx : ctx)) return;
      var c = AF.canon(o.l, t), k = t + ":" + c;
      if (Object.prototype.hasOwnProperty.call(BLOCK, k) && !(BLOCK[k] && grp === BLOCK[k])) return;   // block list (see BLOCK)
      if (reg.amb[c] && (t === "ac" || t === "rg")) {                             // same name, two different things: let the context decide
        var want = grp === "Threat actors (MITRE ATT&CK)" ? "ac" : ransomCtx ? "rg" : "ac";
        if (t !== want) return;
      }
      k = reg.same[k] || k;
      if (t === "lm" && ["ac", "mw", "rg", "vd"].some(function (tt) { var kk = tt + ":" + c; return out[reg.same[kk] || kk]; })) return;   // already known under a typed name
      var n = out[k] || (out[k] = { k: k, l: reg.label[k] || o.l, names: [] });
      if (t === "lm") n.lm = 1;
      [o.l, o.m].forEach(function (x) { if (x && n.names.indexOf(x) < 0) n.names.push(x); });
    });
    return out;
  };

  /* ---------- 4. Association tests ---------- */
  function ln(x) { return Math.log(x); }
  /* Signed log-likelihood ratio (G-squared) for a 2x2 table: c docs name both, na and nb name each, N docs in all. */
  AF.g2 = function (c, na, nb, N) {
    if (!(N > 0) || na <= 0 || nb <= 0) return { g2: 0, lift: 0, p: 1 };
    c = Math.min(c, na, nb); N = Math.max(N, na + nb - c);
    var o = [c, na - c, nb - c, N - na - nb + c], e = [na * nb / N, na * (N - nb) / N, (N - na) * nb / N, (N - na) * (N - nb) / N], g = 0;
    for (var i = 0; i < 4; i++) if (o[i] > 0 && e[i] > 0) g += o[i] * ln(o[i] / e[i]);
    g = Math.max(0, 2 * g);
    var lift = c * N / (na * nb), p = AF.chi1(g);
    return { g2: lift >= 1 ? g : -g, lift: lift, p: lift >= 1 ? p : 1 };
  };
  /* Upper tail of chi-squared with one degree of freedom: erfc(sqrt(x/2)). */
  AF.chi1 = function (x) {
    if (x <= 0) return 1; var z = Math.sqrt(x / 2), t = 1 / (1 + 0.3275911 * z);
    var y = ((((1.061405429 * t - 1.453152027) * t + 1.421413741) * t - 0.284496736) * t + 0.254829592) * t * Math.exp(-z * z);
    return Math.max(0, Math.min(1, y));
  };
  /* Benjamini-Hochberg: sets .q on each item from its .p. */
  AF.bh = function (items) {
    var a = items.slice().sort(function (x, y) { return x.p - y.p; }), m = a.length, prev = 1;
    for (var i = m - 1; i >= 0; i--) { prev = Math.min(prev, a[i].p * m / (i + 1)); a[i].q = prev; }
    return items;
  };
  function inter(a, b) { var i = 0, j = 0, n = 0; while (i < a.length && j < b.length) { if (a[i] === b[j]) { n++; i++; j++; } else if (a[i] < b[j]) i++; else j++; } return n; }
  AF.inter = inter;

  /* The corpus: every record Argos holds for this kind of search, de-duplicated, with the entities each one names. */
  AF.corp = null; AF._corpP = null; AF._corpSig = "";
  AF.buildCorpus = function (D, api, sig, onProgress) {
    if (AF.corp && AF._corpSig === sig) return Promise.resolve(AF.corp);
    if (AF._corpP && AF._corpSig === sig) return AF._corpP;
    AF._corpSig = sig; AF.corp = null;
    AF._corpP = (async function () {
      var seen0 = D._llmSeen, drop0 = D._llmDrop;
      var recs = api.finders(D, [], false), ex = api.extractors(D), post = {}, seen = {}, N = 0, docs = [], t0 = Date.now(), tick = t0;
      for (var i = 0; i < recs.length; i++) {
        var r = recs[i];
        if (!r.x || r.ref) continue;                                                    // catalogue and reference rows are not reporting
        var dk = AF.dupKey(r.t, r.u); if (seen[dk]) continue; seen[dk] = 1;
        var es = api.entsOf(r, ex, D), ks = Object.keys(es).filter(function (k) { return k.slice(0, 3) !== "st:"; });
        var id = N++;
        for (var j = 0; j < ks.length; j++) (post[ks[j]] = post[ks[j]] || []).push(id);
        if (ks.length > 1 && ks.some(function (k) { return /^(cve|ac|rg):/.test(k); })) docs.push({ e: ks, p: AF.pub(r), d: r.d || "" });
        if ((i & 63) === 63 && Date.now() - tick > 24) { if (onProgress) onProgress(i / recs.length); await new Promise(function (ok) { setTimeout(ok, 0); }); tick = Date.now(); if (AF._corpSig !== sig) return null; }
      }
      D._llmSeen = seen0; D._llmDrop = drop0;
      var C = { N: N, post: post, ms: Date.now() - t0, records: recs.length, sig: sig };
      C.df = function (k) { return (post[k] || []).length; };
      C.pair = function (a, b) { var A = post[a], B = post[b]; if (!A || !B) return null; var c = inter(A, B); var s = AF.g2(c, A.length, B.length, N); s.c = c; s.na = A.length; s.nb = B.length; return s; };
      C.cal = AF.calibrate(C, docs, D);
      AF.corp = C; return C;
    })();
    return AF._corpP;
  };

  /* ---------- confidence ---------- */
  /* f: {w: distinct items, pubs: distinct publishers, age: days since newest (or null), q: FDR q-value or null, lift, cg: corpus items naming both or null} */
  AF.tested = function (f) { return f.q != null && f.q < 0.05 && (f.lift == null || f.lift > 1) && (f.cg == null ? f.w : f.cg) >= 5; };
  AF.conf = function (f) {
    var w = Math.max(1, f.w || 1), pubs = Math.max(1, f.pubs || 1);
    var base = 1 - Math.exp(-(0.28 * Math.min(w, 8) + 0.5 * (Math.min(pubs, 4) - 1)));
    var rf = f.age == null ? 0.85 : f.age <= 7 ? 1 : f.age <= 30 ? 0.94 : f.age <= 90 ? 0.84 : 0.7;
    var ok = AF.tested(f), sf = ok ? 1 : (f.lift != null && f.lift < 1) ? 0.4 : (f.q != null && f.q < 0.2) ? 0.8 : 0.62;
    var c = base * rf * sf;
    if (pubs === 1) c = Math.min(c, 0.6);          // one publisher cannot corroborate itself
    if (!ok) c = Math.min(c, 0.64);               // untested or too few items: never High
    return Math.max(0.05, Math.min(0.95, c));
  };
  AF.band = function (c) { return c < 0.35 ? "Low" : c < 0.65 ? "Medium" : "High"; };

  /* ---------- 7. Measured precision ---------- */
  /* Uses links whose truth is on file. CVE-vendor: right when CISA KEV lists that CVE under that vendor (wrong when it lists another).
     Actor-malware: counted as documented when ATT&CK says the group uses it. */
  AF.calibrate = function (C, docs, D) {
    var kev = {}; ((D && D.kev && D.kev.vulnerabilities) || []).forEach(function (v) { kev[v.cveID] = "vd:" + AF.canon(v.vendorProject); });
    var reg = AF.registry(D), pairs = {};
    function add(a, b, kind, doc) { var id = a + "|" + b, p = pairs[id] || (pairs[id] = { a: a, b: b, kind: kind, pubs: {}, n: 0, newest: "" }); p.n++; p.pubs[doc.p] = 1; if (doc.d > p.newest) p.newest = doc.d; }
    docs.forEach(function (doc) {
      var cv = [], vd = [], ac = [], mw = [];
      doc.e.forEach(function (k) { var t = k.slice(0, k.indexOf(":")); if (t === "cve") cv.push(k); else if (t === "vd") vd.push(k); else if (t === "ac" || t === "rg") ac.push(k); else if (t === "mw") mw.push(k); });
      if (cv.length <= 6 && vd.length <= 6) cv.forEach(function (c) { if (kev[c.slice(4)]) vd.forEach(function (v) { add(c, v, "cve", doc); }); });
      if (ac.length <= 6 && mw.length <= 6) ac.forEach(function (a) { if (reg.g[a]) mw.forEach(function (m) { if (reg.s[m]) add(a, m, "uses", doc); }); });
    });
    var L = Object.keys(pairs).map(function (k) { return pairs[k]; }).filter(function (p) { return p.n >= 2; });
    L.forEach(function (p) { var s = C.pair(p.a, p.b) || { p: 1, lift: 0, c: p.n }; p.p = s.p; p.lift = s.lift; p.cg = s.c; });
    AF.bh(L);
    var out = { cve: { Low: [0, 0], Medium: [0, 0], High: [0, 0] }, uses: { Low: [0, 0], Medium: [0, 0], High: [0, 0] }, n: L.length };
    L.forEach(function (p) {
      var age = p.newest ? (Date.now() - Date.parse(p.newest)) / 864e5 : null;
      var b = AF.band(AF.conf({ w: p.n, pubs: Object.keys(p.pubs).length, age: age, q: p.q, lift: p.lift, cg: p.cg })), ok;
      if (p.kind === "cve") ok = kev[p.a.slice(4)] === p.b;
      else { var g = reg.g[p.a], names = {}; (g.s || []).forEach(function (sn) { names[AF.key("mw", sn)] = 1; }); ok = !!names[p.b]; }
      out[p.kind][b][0]++; if (ok) out[p.kind][b][1]++;
    });
    return out;
  };
  AF.calText = function (cal) {
    if (!cal) return "";
    function row(o, word) { return ["High", "Medium", "Low"].map(function (b) { var n = o[b][0], k = o[b][1]; return b + " " + (n >= 8 ? Math.round(100 * k / n) + "% (" + k + " of " + n + ")" : n ? k + " of " + n + ", too few to rate" : "none to check"); }).join("; "); }
    var nc = cal.cve.High[0] + cal.cve.Medium[0] + cal.cve.Low[0], nu = cal.uses.High[0] + cal.uses.Medium[0] + cal.uses.Low[0];
    if (!nc && !nu) return "No link in the data could be checked against a reference list, so the confidence bands are not measured yet.";
    return "Measured on the links that can be checked. " +
      (nc ? "A CVE named with a vendor, right when CISA KEV lists it under that vendor: " + row(cal.cve) + ". These are the easiest links to get right, so read the figures as a ceiling for other kinds. " : "") +
      (nu ? "An actor named with malware, share that ATT&CK documents: " + row(cal.uses) + ". Undocumented does not mean wrong." : "");
  };

  /* ---------- 6. Link types from the wording ---------- */
  /* Each rule: the type, the words that signal it, which kinds of thing can act (subj) and be acted on (obj), and whether it is mutual. */
  var ACT = { ac: 1, rg: 1, mw: 1 }, STATE = { co: 1, lm: 1 };
  var REL = [
    { ty: "exploits", re: /\b(?:exploit(?:s|ed|ing)?|weaponi[sz](?:es|ed|ing)?|abus(?:es|ed|ing))\b/, subj: ACT, obj: { cve: 1, vd: 1 } },
    { ty: "patches", re: /\b(?:patch(?:es|ed)?|fix(?:es|ed)?|mitigat(?:es|ed))\b/, subj: { vd: 1 }, obj: { cve: 1 } },
    { ty: "uses", re: /\b(?:us(?:es|ed|ing)|deploy(?:s|ed|ing)?|deliver(?:s|ed|ing)?|drop(?:s|ped)|distribut(?:es|ed|ing)|install(?:s|ed))\b/, subj: { ac: 1, rg: 1 }, obj: { mw: 1, tq: 1, cve: 1 } },
    { ty: "attributed to", re: /\b(?:attribut(?:es|ed) to|linked to|tied to|blamed on|traced to|operated by|run by|affiliated with|backed by|sponsored by)\b/, subj: { mw: 1, ac: 1, rg: 1, ip: 1, cve: 1 }, obj: { ac: 1, rg: 1, co: 1 }, fixed: 1 },
    { ty: "targets", re: /\b(?:attack(?:s|ed|ing)?|target(?:s|ed|ing)?|hit|hits|struck|strikes?|breach(?:es|ed)?|hack(?:s|ed)?|compromis(?:es|ed)|infiltrat(?:es|ed)|bomb(?:s|ed)?|shell(?:s|ed)?|raid(?:s|ed)?|invad(?:es|ed)|seiz(?:es|ed))\b/, subj: { ac: 1, rg: 1, mw: 1, co: 1 }, obj: { co: 1, sc: 1, vd: 1, lm: 1 }, ok: function (st, ot) { return st !== "co" || ot === "co"; } },
    { ty: "sanctions", re: /\b(?:sanction(?:s|ed|ing)?|blacklist(?:s|ed)?)\b/, subj: STATE, obj: { co: 1, lm: 1, ac: 1, rg: 1 } },
    { ty: "accuses", re: /\b(?:accus(?:es|ed)|blam(?:es|ed)|condemn(?:s|ed))\b/, subj: STATE, obj: { co: 1, lm: 1, ac: 1, rg: 1 } },
    { ty: "claims", re: /\bclaim(?:s|ed)?\b/, subj: { ac: 1, rg: 1 }, obj: { co: 1, sc: 1, vd: 1, lm: 1 } },
    { ty: "talks with", re: /\b(?:talks?|negotiat\w+|agreement|deal|pact|treaty|ceasefire|partnership|alliance|cooperat\w+|joint)\b/, subj: { co: 1 }, obj: { co: 1 }, sym: 1 }
  ];
  var NEG = /\b(?:den(?:y|ies|ied)|no evidence|not (?:linked|attributed|responsible|behind|involved)|rul(?:es|ed) out|refut\w+|dismiss(?:es|ed)|reject(?:s|ed)?)\b/;
  var HEDGE = /\b(?:alleged(?:ly)?|suspected|reportedly|purported(?:ly)?|may have|might have|possibly|unconfirmed|unverified)\b/;
  var AUX_BY = /\b(?:was|were|been|is|are|being|got)\b[^.]{0,40}\bby\b/;
  /* a clause ends at sentence punctuation, a line break, or the separators feeds put between a headline and its tags */
  var BREAK = /[.!?;]\s|[\n\u00b7|\u2022]|\s[-\u2013\u2014]\s|:\s/;
  function firstAt(low, names) { var best = -1, len = 0; names.forEach(function (n) { n = String(n || "").toLowerCase(); if (n.length < 2) return; var i = low.indexOf(n); if (i > -1 && (best < 0 || i < best)) { best = i; len = n.length; } }); return best < 0 ? null : [best, best + len]; }
  /* Reads one record. Returns null, or {ty, from: "a"|"b"|"", pol: "stated"|"alleged"|"denied"}. It fires only when both names sit in
     one clause, at most 110 characters apart. Headlines drop "was", so "X breached through Y" and "X hit by Y" are read as passive:
     with "by" the second name acts; with any other preposition nothing is claimed between the two. */
  AF.relOf = function (text, A, B) {
    var low = String(text || "").toLowerCase(), pa = firstAt(low, A.names), pb = firstAt(low, B.names);
    if (!pa || !pb) return null;
    var first = pa[0] <= pb[0] ? pa : pb, second = first === pa ? pb : pa, gap = second[0] - first[1];
    if (gap < 1 || gap > 110) return null;
    var between = low.slice(first[1], second[0]); if (BREAK.test(between) || between.split(/\s+/).length > 16) return null;
    var s0 = first[0], s1 = second[1], m;
    while (s0 > 0 && !/[.!?;\n\u00b7|]/.test(low[s0 - 1])) s0--;
    while (s1 < low.length && !/[.!?;\n\u00b7|]/.test(low[s1])) s1++;
    var sent = low.slice(s0, s1), fa = first === pa ? "a" : "b", ft = fa === "a" ? A.t : B.t, st2 = fa === "a" ? B.t : A.t;
    for (var i = 0; i < REL.length; i++) {
      var R = REL[i]; m = R.re.exec(between);
      /* a mutual link can be worded after the pair: "X and Y signed a pact" */
      if (!m && R.sym && between.trim().split(/\s+/).length <= 4 && R.re.test(low.slice(second[1], Math.min(s1, second[1] + 70)))) return { ty: R.ty, from: "", pol: NEG.test(sent) ? "denied" : HEDGE.test(sent) ? "alleged" : "stated" };
      if (!m) continue;
      var rest = between.slice(m.index + m[0].length).trim(), from = fa, passive = false;
      if (!R.fixed && !R.sym) {
        if (/^by\b/.test(rest) || AUX_BY.test(between)) passive = true;
        else if (/(?:ed|struck|hit)$/.test(m[0]) && /^(?:through|via|in|after|using|with|during|as|over|at|amid|following|from)\b/.test(rest)) return null;
      }
      if (passive) from = fa === "a" ? "b" : "a";
      var sT = from === fa ? ft : st2, oT = from === fa ? st2 : ft;
      if (!R.subj[sT] || !R.obj[oT] || (R.ok && !R.ok(sT, oT))) {
        /* the other way round is only believed for the fixed phrases ("attributed to", "backed by") */
        if (!R.fixed || !R.subj[ft] || !R.obj[st2]) continue;
        from = fa;
      }
      return { ty: R.ty, from: R.sym ? "" : from, pol: NEG.test(sent) ? "denied" : HEDGE.test(sent) ? "alleged" : "stated" };
    }
    return null;
  };
  /* Tallies the wording across a link's records (up to 16 separate items). The type with most items wins; when the items point
     both ways (strikes in both directions), no direction is claimed. Denials are counted apart and never drawn as a link type. */
  AF.relTally = function (recs, A, B) {
    var t = {}, checked = 0, den = 0, seen = {};
    for (var i = 0; i < recs.length && checked < 16; i++) {
      var r = recs[i]; if (!r) continue; var dk = AF.dupKey(r.t, r.u); if (seen[dk]) continue; seen[dk] = 1; checked++;
      var x = AF.relOf(r.x || r.t, A, B); if (!x) continue;
      if (x.pol === "denied") { den++; continue; }
      var o = t[x.ty] || (t[x.ty] = { ty: x.ty, n: 0, alleged: 0, a: 0, b: 0 }); o.n++; if (x.pol === "alleged") o.alleged++; if (x.from) o[x.from]++;
    }
    var best = null; Object.keys(t).forEach(function (k) { if (!best || t[k].n > best.n) best = t[k]; });
    if (!best && !den) return null;
    var from = "", both = 0;
    if (best) { var hi = Math.max(best.a, best.b), lo = Math.min(best.a, best.b); if (hi && lo * 2.5 >= hi) both = 1; else if (hi) from = best.a >= best.b ? "a" : "b"; }
    return { ty: best ? best.ty : "", from: from, both: both, n: best ? best.n : 0, alleged: best ? best.alleged : 0, denied: den, of: checked };
  };

  /* ---------- 9. Lead and lag between two daily series ---------- */
  /* Day-to-day changes, with the usual level for each weekday taken out: news and feed counts dip every weekend,
     and two series that only share that rhythm are not related. */
  AF.diff = function (v) { var o = []; for (var i = 1; i < v.length; i++) o.push(v[i] != null && v[i - 1] != null ? v[i] - v[i - 1] : null); return o; };
  AF.deWeek = function (d, startDow) {
    var sum = [0, 0, 0, 0, 0, 0, 0], cnt = [0, 0, 0, 0, 0, 0, 0], i, w;
    for (i = 0; i < d.length; i++) if (d[i] != null) { w = (startDow + i + 1) % 7; sum[w] += d[i]; cnt[w]++; }
    return d.map(function (x, j) { if (x == null) return null; var k = (startDow + j + 1) % 7; return cnt[k] >= 2 ? x - sum[k] / cnt[k] : x; });
  };
  /* Counts are compared on a log scale, so a weekend dip of "half as many" is the same size whether the week was busy or quiet. */
  AF.isCount = function (v) { for (var i = 0, n = 0; i < v.length; i++) if (v[i] != null) { if (v[i] < 0 || v[i] !== Math.round(v[i])) return false; n++; } return n > 0; };
  AF.prep = function (v, startDow, count) { if (count == null) count = AF.isCount(v); if (count) v = v.map(function (x) { return x == null ? null : Math.log(1 + x); }); return AF.deWeek(AF.diff(v), startDow || 0); };
  /* Pearson correlation of a[i] with b[i+L]. */
  AF.corrAt = function (a, b, L, min) {
    var n = a.length, sx = 0, sy = 0, sxx = 0, syy = 0, sxy = 0, m = 0, i, j, x, y;
    for (i = 0; i < n; i++) { j = i + L; if (j < 0 || j >= n) continue; x = a[i]; y = b[j]; if (x == null || y == null) continue; m++; sx += x; sy += y; sxx += x * x; syy += y * y; sxy += x * y; }
    if (m < (min || 14)) return null;
    var vx = sxx - sx * sx / m, vy = syy - sy * sy / m;
    return vx > 1e-12 && vy > 1e-12 ? (sxy - sx * sy / m) / Math.sqrt(vx * vy) : 0;
  };
  function acf(a, k) { var r = AF.corrAt(a, a, k, 8); return r == null ? 0 : r; }
  /* How many independent days the pair is worth once each series' own day-to-day memory is counted. */
  AF.nEff = function (a, b) { var n = 0, i, s = 1; for (i = 0; i < a.length; i++) if (a[i] != null && b[i] != null) n++; for (var k = 1; k <= 7; k++) s += 2 * acf(a, k) * acf(b, k); return Math.max(4, Math.min(n, n / Math.max(1, s))); };
  /* Spread of the correlation when the two series cannot be related: slide one round against the other by every offset
     outside the lag window. This keeps each series' own shape (its memory from day to day), which a textbook band ignores. */
  AF.nullSd = function (a, b, maxLag) {
    var n = a.length, ss = 0, m = 0, d, i;
    for (d = maxLag + 1; d <= n - maxLag - 1; d++) {
      var bs = new Array(n); for (i = 0; i < n; i++) bs[i] = b[(i + d) % n];
      var r = AF.corrAt(a, bs, 0); if (r != null) { ss += r * r; m++; }
    }
    return m >= 60 ? { sd: Math.sqrt(ss / m), m: m } : null;
  };
  /* Scans lags -maxLag..+maxLag and asks one question: is the strongest bar stronger than chance makes the strongest of
     that many bars? The band is set so that, for unrelated series, any bar at all crosses it about one time in twenty. */
  AF.lagScan = function (va, vb, startDow, maxLag) { return AF.lagScanPrepared(AF.prep(va, startDow), AF.prep(vb, startDow), maxLag); };
  AF.lagScanPrepared = function (a, b, maxLag) {
    maxLag = maxLag || 7;
    var n = a.length, rows = [], best = null, L, r, lags = 2 * maxLag + 1;
    for (L = -maxLag; L <= maxLag; L++) { r = AF.corrAt(a, b, L); rows.push(r); if (r != null && (!best || Math.abs(r) > Math.abs(best.r))) best = { L: L, r: r }; }
    var out = { rows: rows, best: best, n: n, lags: lags, band: null, p: null, method: "", sd: null };
    if (!best) return out;
    /* the wider of two estimates of the chance spread: measured by sliding (when there are enough days), and the textbook one adjusted for memory */
    var ns = AF.nullSd(a, b, maxLag), sd = 1 / Math.sqrt(AF.nEff(a, b));
    if (ns) { sd = Math.max(sd, ns.sd); out.method = "shift"; out.shifts = ns.m; } else out.method = "fixed";
    var z = Math.abs(best.r) / sd;
    out.sd = sd; out.band = AF.zMax(lags) * sd; out.p = Math.min(1, lags * AF.chi1(z * z));
    out.sig = out.p < 0.05;
    return out;
  };
  /* Two-sided 5% point for the largest of k bars (Bonferroni): 1.96 for one bar, 2.94 for fifteen. */
  AF.zMax = function (k) { var lo = 0, hi = 8, mid; for (var i = 0; i < 50; i++) { mid = (lo + hi) / 2; if (k * AF.chi1(mid * mid) > 0.05) lo = mid; else hi = mid; } return (lo + hi) / 2; };
  /* Same-day correlation for every pair of series, with the false-discovery rate held at 5% across all the pairs tested. */
  AF.pairGrid = function (list, startDow) {
    var P = list.map(function (v) { return AF.prep(v, startDow); }), cells = [], i, j;
    for (i = 0; i < P.length; i++) for (j = i + 1; j < P.length; j++) {
      var r = AF.corrAt(P[i], P[j], 0); if (r == null) { cells.push({ i: i, j: j, r: null, p: 1 }); continue; }
      var ns = AF.nullSd(P[i], P[j], 7), sd = Math.max(ns ? ns.sd : 0, 1 / Math.sqrt(AF.nEff(P[i], P[j]))), z = Math.abs(r) / sd;
      cells.push({ i: i, j: j, r: r, p: AF.chi1(z * z), sd: sd });
    }
    AF.bh(cells); cells.forEach(function (c) { c.sig = c.r != null && c.q < 0.05; });
    return { cells: cells, n: P.length ? P[0].length : 0 };
  };

  if (typeof module !== "undefined" && module.exports) module.exports = AF; else root.AF = AF;
})(typeof window !== "undefined" ? window : this);
