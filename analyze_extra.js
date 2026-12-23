/* Extras for the Argos static analyzer: score explanation, benign-context hints, fuzzy hash, YARA-style rule packs,
   known-good hashes, sample comparison, and report additions. Reads data only; never runs anything.
   Load after analyze_engine.js (and analyze_fuzzy.js, analyze_yara.js, analyze_formats.js when they are available). */
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory(require("./analyze_engine.js"), { fuzzy: require("./analyze_fuzzy.js"), yara: require("./analyze_yara.js"), formats: require("./analyze_formats.js"), docs: require("./analyze_docs.js") });
  else factory(root.ArgosAnalyze, root.ArgosAnalyzeParts || {});
})(typeof self !== "undefined" ? self : this, function (AN, parts) {
  "use strict";
  var H = AN.h, SEV = AN.SEV, fz = parts.fuzzy, yr = parts.yara;
  if (parts.formats) parts.formats.install(AN);
  if (parts.docs) parts.docs.install(AN, parts.formats && parts.formats.msiName);

  /* ---------- 1. why the verdict is what it is ---------- */
  function explain(v, cfg) {
    if (!v) return null; var w = (cfg && cfg.severity_weights) || { info: 0, low: 5, medium: 15, high: 30, critical: 50 }, steps = (cfg && cfg.verdict) || [], L = [];
    var parts2 = (v.parts || []).slice().sort(function (a, b) { return b.weight - a.weight; }), real = parts2.filter(function (p) { return p.sev !== "info"; });
    if (!parts2.length) L.push("No rule fired, so the score is 0.");
    else {
      L.push("Each rule counts once, however often it matches. Weights: " + SEV.map(function (s) { return s + " " + (w[s] || 0); }).join(", ") + ".");
      L.push("Added up: " + parts2.map(function (p) { return p.weight; }).join(" + ") + " = " + v.raw + (v.raw > 100 ? ", capped at 100" : "") + ".");
    }
    if (!real.length && parts2.length) L.push("Only informational findings fired, which never raise the verdict above \"none\".");
    var byScore = v.forced ? v.forced.scoreLevel : v.level, band = (v.bands || steps).filter(function (s) { return s.id === byScore; })[0];
    if (real.length) L.push("Score " + v.score + " falls in the \"" + byScore + "\"" + (band && band.min ? " band (from " + band.min + ")" : " band") + ".");
    if (v.forced) L.push("Override: a finding with severity \"" + v.forced.severity + "\" forces the verdict to at least \"" + v.forced.level + "\", whatever the score, because one serious behaviour is enough to deserve a look.");
    return { score: v.score, raw: v.raw, level: v.level, lines: L, parts: parts2.map(function (p) { return { id: p.id, title: p.title, severity: p.sev, weight: p.weight }; }), forced: v.forced || null };
  }

  /* ---------- 2. context that can explain findings (never changes the verdict) ---------- */
  function contextOf(kind, headText, res, cfg) {
    var out = [], list = (cfg && cfg.benign_context) || [];
    list.forEach(function (c) {
      if (c.applies && c.applies !== "any" && c.applies !== kind) return;
      try { if (new RegExp(c.re, c.flags == null ? "i" : c.flags).test(headText)) out.push({ id: c.id, label: c.label, note: c.note, affects: c.affects || [] }); } catch (e) { /* bad context rule: skip */ }
    });
    if (res.details && res.details.pe && res.details.pe.signature) out.push({ id: "signed_pe", label: "Has an Authenticode signature block", note: "A signature is present, but Argos does not check that it is valid or who signed it. Check it in Windows file properties or with sigcheck.", affects: [] });
    return out;
  }

  /* ---------- 3. fingerprint used for fuzzy hash, compare and saved reports ---------- */
  function fnv32(s) { return H.fnv(s) >>> 0; }
  function sketch(strs, k) { var seen = {}, v = []; strs.forEach(function (s) { if (s.length >= 8 && !seen[s]) { seen[s] = 1; v.push(fnv32(s)); } }); v.sort(function (a, b) { return a - b; }); return v.slice(0, k || 2000); }
  function bytesFingerprint(u8, res) {
    var fp = { strs: [], imports: [], sections: [] }; var lim = u8.subarray(0, Math.min(u8.length, 8e6)); fp.strs = sketch(H.extractStrings(lim, 8).map(function (x) { return x.s; }));
    var pe = res.details && res.details.pe; if (pe && pe.ok) { fp.sections = pe.sections.map(function (s) { return s.name; }); pe.imports.forEach(function (d) { d.funcs.slice(0, 400).forEach(function (f) { if (fp.imports.length < 600) fp.imports.push(d.dll.toLowerCase() + "!" + f.toLowerCase()); }); }); fp.imphash = pe.imphash || ""; }
    return fp;
  }
  function textFingerprint(text) { return { strs: sketch(text.split(/\r?\n/).map(function (l) { return l.trim().replace(/\s+/g, " "); }).filter(function (l) { return l.length >= 12; })), imports: [], sections: [] }; }
  function jaccardSketch(a, b) {
    if (!a.length || !b.length) return null; var k = Math.min(Math.max(a.length, b.length), 2000), i = 0, j = 0, taken = 0, both = 0;
    while (taken < k && (i < a.length || j < b.length)) { var x = i < a.length ? a[i] : Infinity, y = j < b.length ? b[j] : Infinity; if (x === y) { both++; i++; j++; } else if (x < y) i++; else j++; taken++; }
    return taken ? both / taken : null;
  }

  /* ---------- 4. YARA-style rule packs ---------- */
  function yaraApply(buf, res, opts) {
    if (!yr || !opts || !opts.yara || !opts.yara.length) return; var r = yr.scan(opts.yara, buf), F = H.F;
    res.details = res.details || {}; res.details.yara = { rules: opts.yara.length, scanned: r.scanned, truncated: r.truncated, skipped: r.skipped, hits: r.hits.map(function (h) { return h.rule; }) };
    r.hits.forEach(function (h) {
      var sev = String(h.meta.severity || h.meta.sev || "medium").toLowerCase(); if (SEV.indexOf(sev) < 0) sev = "medium";
      var f = F("yara_" + h.rule, "Rule pack match: " + h.rule, "rule pack", sev, h.meta.attack || h.meta.mitre || "", h.meta.description || h.meta.desc || "A rule from your own rule pack matched. See the rule for what it looks for.",
        h.matches.slice(0, 6).map(function (m) { return m.id + " ×" + m.count + (m.offsets.length ? " at offset " + m.offsets.slice(0, 3).join(", ") : ""); }));
      f.rule = true; f.yara = true; res.findings.push(f);
    });
    if (r.skipped.length) res.notes.push(r.skipped.length + " rule" + (r.skipped.length === 1 ? "" : "s") + " in the pack could not be run (" + r.skipped.slice(0, 3).map(function (s) { return s.name + ": " + s.why; }).join("; ") + (r.skipped.length > 3 ? "; …" : "") + "). A skipped rule is not a clean result.");
  }

  /* ---------- hooks ---------- */
  AN.use({
    "*": function (u8, res, cfg, opts) {
      res.hashes = res.hashes || {};
      if (fz && u8.length >= 64) { res.hashes.ssdeep = fz.hash(u8); }
      var head = res.script && res.script.text ? res.script.text.slice(0, 200000) : H.latin1(u8, 0, Math.min(u8.length, 6e6)); res.context = contextOf(res.script ? "script" : "file", head, res, cfg);
      res.cmp = bytesFingerprint(u8, res);
      yaraApply(u8, res, opts);
    },
    "$text": function (text, res, cfg, opts) {
      var b = new TextEncoder().encode(text); res.hashes = res.hashes || {}; if (fz && b.length >= 64) res.hashes.ssdeep = fz.hash(b);
      if (!opts || !opts.noContext) res.context = contextOf("script", text.slice(0, 200000), res, cfg);
      if (opts && opts.yara) { res.notes = res.notes || []; res.details = res.details || {}; yaraApply(b, res, opts); }
      if (!opts || !opts.noDecode) res.cmp = textFingerprint(text);
    },
    "$summary": function (res, out) {
      if (res.context && res.context.length) out.context = res.context;
      if (res.verdict) out.explanation = explain(res.verdict, res.cfgForExplain);
      if (res.details && res.details.yara) out.rule_pack = res.details.yara;
      if (res.knownGood) out.known_good = res.knownGood;
      if (res.caseNotes) out.analyst_notes = res.caseNotes;
      if (res.cmp) out.fingerprint = { imphash: (res.cmp.imphash || undefined), sections: res.cmp.sections, imports: res.cmp.imports.slice(0, 400), strings: res.cmp.strs.slice(0, 1000) };
      if (res.notes && res.notes.length) out.notes = res.notes;
      var d = res.details || {}, f = {};
      ["lnk", "iso", "onenote", "msi", "dotnet", "jar", "apk", "nested"].forEach(function (k) { if (d[k]) f[k] = d[k]; }); if (Object.keys(f).length) out.formats = JSON.parse(JSON.stringify(f, function (k, v) { return v instanceof Uint8Array ? undefined : v; }));
    },
    "$md": function (s, L) {
      if (s.known_good) { L.push(""); L.push("> **Known-good hash match:** " + s.known_good.name + (s.known_good.source ? " (" + s.known_good.source + ")" : "") + ". The findings above are probably expected behaviour for this file."); }
      if (s.explanation) { L.push(""); L.push("## Why this score"); L.push(""); s.explanation.lines.forEach(function (x) { L.push("- " + x); }); s.explanation.parts.forEach(function (p) { L.push("    - +" + p.weight + " " + p.severity + ": " + p.title); }); }
      if (s.context && s.context.length) { L.push(""); L.push("## Context that can explain findings"); L.push(""); s.context.forEach(function (c) { L.push("- **" + c.label + "**: " + c.note); }); }
      if (s.hashes && s.hashes.ssdeep) { L.push(""); L.push("Fuzzy hash (ssdeep format): `" + s.hashes.ssdeep + "`"); }
      if (s.analyst_notes) { L.push(""); L.push("## Analyst notes"); L.push(""); L.push(String(s.analyst_notes)); }
    }
  });

  /* ---------- 5. known-good hashes ---------- */
  /* Looks up the SHA-256, SHA-1 and MD5 in data/known_good/XX.json shards (same shard rule as the indicator tags) and in a list the user keeps in the page. */
  function checkKnownGood(res, fetchJSON, local) {
    if (!res.hashes) return Promise.resolve(res); var vals = ["sha256", "sha1", "md5"].map(function (k) { return res.hashes[k]; }).filter(Boolean).map(function (x) { return String(x).toLowerCase(); });
    for (var i = 0; i < vals.length; i++) if (local && local[vals[i]]) { res.knownGood = { hash: vals[i], name: local[vals[i]].n || "file you marked as known-good", source: local[vals[i]].s || "your own list" }; return Promise.resolve(res); }
    var seen = {}, jobs = vals.map(function (v) { var sh = AN.shard(v); if (seen[sh]) return null; seen[sh] = 1; return Promise.resolve(fetchJSON("data/known_good/" + sh + ".json")).then(function (d) { return d || {}; }).catch(function () { return {}; }); }).filter(Boolean);
    return Promise.all(jobs).then(function (shards) { vals.forEach(function (v) { shards.forEach(function (d) { if (!res.knownGood && d && Object.prototype.hasOwnProperty.call(d, v)) res.knownGood = { hash: v, name: d[v].n || "known-good file", source: d[v].s || "data/known_good" }; }); }); return res; });
  }

  /* ---------- 6. compare two samples (results or saved reports) ---------- */
  function fpOf(x) {
    var s = x.tool ? x : null;
    if (s) { return { name: s.name || "sample", hashes: s.hashes || {}, type: s.type, size: s.size, verdict: s.verdict, findings: (s.findings || []).map(function (f) { return { id: f.id, title: f.title, sev: f.severity }; }), iocs: flat(s.indicators), imphash: (s.fingerprint && s.fingerprint.imphash) || (s.pe && s.pe.imphash) || "", sections: (s.fingerprint && s.fingerprint.sections) || (s.pe && s.pe.sections.map(function (q) { return q.name; })) || [], imports: (s.fingerprint && s.fingerprint.imports) || [], strs: (s.fingerprint && s.fingerprint.strings) || [] }; }
    var c = x.cmp || { strs: [], imports: [], sections: [] };
    return { name: x.name || "sample", hashes: x.hashes || {}, type: x.type && x.type.desc, size: x.size, verdict: x.verdict, findings: (x.findings || []).map(function (f) { return { id: f.id, title: f.title, sev: f.sev }; }), iocs: flat(x.iocs), imphash: c.imphash || (x.details && x.details.pe && x.details.pe.imphash) || "", sections: c.sections, imports: c.imports, strs: c.strs };
  }
  function flat(io) { var o = []; if (!io) return o; ["urls", "ips", "domains", "emails", "cves", "hashes"].forEach(function (k) { (io[k] || []).forEach(function (v) { o.push(String(typeof v === "string" ? v : v.value || v.v || "").toLowerCase()); }); }); return o.filter(Boolean); }
  function inter(a, b) { var s = {}; a.forEach(function (x) { s[x] = 1; }); return H.uniq(b.filter(function (x) { return s[x]; })); }
  function minus(a, b) { var s = {}; b.forEach(function (x) { s[x] = 1; }); return H.uniq(a.filter(function (x) { return !s[x]; })); }
  function compare(a, b) {
    var A = fpOf(a), B = fpOf(b), same = !!(A.hashes.sha256 && A.hashes.sha256 === B.hashes.sha256), out = { a: { name: A.name, verdict: A.verdict && A.verdict.label, size: A.size, type: A.type }, b: { name: B.name, verdict: B.verdict && B.verdict.label, size: B.size, type: B.type }, identical: same, notes: [] };
    out.fuzzy = fz && A.hashes.ssdeep && B.hashes.ssdeep ? fz.compare(A.hashes.ssdeep, B.hashes.ssdeep) : null;
    out.stringOverlap = jaccardSketch(A.strs, B.strs);
    out.sameImphash = !!(A.imphash && A.imphash === B.imphash); out.imphash = A.imphash || "";
    out.sections = { shared: inter(A.sections, B.sections), onlyA: minus(A.sections, B.sections), onlyB: minus(B.sections, A.sections) };
    out.imports = { shared: inter(A.imports, B.imports).length, onlyA: minus(A.imports, B.imports).slice(0, 40), onlyB: minus(B.imports, A.imports).slice(0, 40), a: A.imports.length, b: B.imports.length };
    var fa = A.findings.map(function (f) { return f.id; }), fb = B.findings.map(function (f) { return f.id; }), ti = {}; A.findings.concat(B.findings).forEach(function (f) { ti[f.id] = f; });
    out.findings = { shared: inter(fa, fb).map(function (i) { return ti[i]; }), onlyA: minus(fa, fb).map(function (i) { return ti[i]; }), onlyB: minus(fb, fa).map(function (i) { return ti[i]; }) };
    out.iocs = { shared: inter(A.iocs, B.iocs), onlyA: minus(A.iocs, B.iocs).length, onlyB: minus(B.iocs, A.iocs).length };
    var sigs = 0; if (same) sigs += 10; if (out.fuzzy >= 50) sigs += 3; else if (out.fuzzy >= 20) sigs += 1; if (out.stringOverlap != null && out.stringOverlap >= 0.5) sigs += 2; if (out.sameImphash) sigs += 2; if (out.iocs.shared.length) sigs += 1;
    out.relation = same ? "identical" : sigs >= 5 ? "very likely related" : sigs >= 3 ? "possibly related" : sigs >= 1 ? "weak overlap" : "no sign of relation";
    if (!same && !A.hashes.ssdeep) out.notes.push("No fuzzy hash for one of the samples (reports saved by an older version have none).");
    if (!A.strs.length || !B.strs.length) out.notes.push("String overlap needs both samples to carry a string sketch.");
    out.notes.push("Similarity is evidence for pivoting, not proof of a shared author. Legitimate files from one vendor also look alike.");
    return out;
  }

  AN.explain = explain; AN.compare = compare; AN.checkKnownGood = checkKnownGood; AN.fuzzy = fz; AN.yara = yr; AN.contextOf = contextOf;
  return AN;
});
