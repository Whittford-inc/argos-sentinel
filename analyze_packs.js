/* Safe import of rule packs for the Argos analyzer: hash pinning, size and shape limits, and a plain-language vetting report.
   Pure functions: no network access here. The page does the download and hands the text to these checks.
   A pack is only ever parsed by Argos's own YARA-style matcher. It is data, never code that runs. */
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory();
  else { root.ArgosAnalyzeParts = root.ArgosAnalyzeParts || {}; root.ArgosAnalyzeParts.packs = factory(); }
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";
  var LIM = { bytes: 1500000, rules: 500, regexLen: 400, regexes: 2000 };

  function subtle() { var c = (typeof globalThis !== "undefined" && globalThis.crypto) || (typeof self !== "undefined" && self.crypto); return c && c.subtle; }
  function utf8bytes(s) { return new TextEncoder().encode(s); }
  function sha256Hex(text) {
    var s = subtle(); if (!s) return Promise.resolve("");
    var b = typeof text === "string" ? utf8bytes(text) : text;
    return s.digest("SHA-256", b).then(function (d) { var u = new Uint8Array(d), o = ""; for (var i = 0; i < u.length; i++) o += (u[i] < 16 ? "0" : "") + u[i].toString(16); return o; });
  }
  /* pull a SHA-256 out of whatever the user pasted: a bare hash, "sha256:HASH", or a sha256sum line "HASH  file.yar" */
  function normHash(s) { var m = /(?:^|[^0-9a-f])([0-9a-f]{64})(?![0-9a-f])/i.exec(String(s || "")); return m ? m[1].toLowerCase() : ""; }

  /* where a pack may be downloaded from: https only, no login in the address, no odd schemes. Relative paths stay on this site. */
  function checkUrl(u, base) {
    u = String(u || "").trim(); if (!u) return { ok: false, reason: "Enter a web address." };
    if (/^[a-z][a-z0-9+.-]*:/i.test(u) && !/^https:\/\//i.test(u)) return { ok: false, reason: "Only https:// addresses are accepted (not " + u.split(":")[0].toLowerCase() + ":)." };
    var url; try { url = new URL(u, base || "https://argos.invalid/"); } catch (e) { return { ok: false, reason: "That does not look like a web address." }; }
    if (url.protocol !== "https:") return { ok: false, reason: "Only https:// addresses are accepted." };
    if (url.username || url.password) return { ok: false, reason: "Addresses with a user name or password are refused." };
    return { ok: true, url: url.href, host: url.hostname, relative: !/^https:\/\//i.test(u) };
  }

  /* look at the pack text before it is loaded: size, rule count, regex shape. Returns warnings (still loadable) and errors (refused). */
  function vet(text) {
    var out = { bytes: 0, rules: 0, names: [], regexes: 0, imports: 0, warnings: [], errors: [], meta: {} };
    text = String(text == null ? "" : text); out.bytes = utf8bytes(text).length;
    if (!text.trim()) { out.errors.push("The pack is empty."); return out; }
    if (out.bytes > LIM.bytes) { out.errors.push("The pack is " + (out.bytes / 1e6).toFixed(1) + " MB; the limit is " + (LIM.bytes / 1e6).toFixed(1) + " MB."); return out; }
    if (/^\s*<(?:!doctype|html|\?xml)/i.test(text) || /<\/?(?:html|body|script)\b/i.test(text.slice(0, 2000))) { out.errors.push("This looks like a web page, not a rule file."); return out; }
    var re = /(?:^|\n)\s*(?:(?:private|global)\s+)*rule\s+([A-Za-z_][A-Za-z0-9_]*)/g, m; while ((m = re.exec(text))) { out.rules++; if (out.names.length < 8) out.names.push(m[1]); if (out.rules > LIM.rules + 1) break; }
    if (!out.rules) out.errors.push("No rules found. Argos reads YARA-style text: rule Name { strings: ... condition: ... }.");
    if (out.rules > LIM.rules) out.errors.push("More than " + LIM.rules + " rules. Split the pack so each part stays quick to run.");
    out.imports = (text.match(/(?:^|\n)\s*import\s+"/g) || []).length;
    if (out.imports) out.warnings.push(out.imports + " import line" + (out.imports === 1 ? "" : "s") + ": rules that need those modules will be listed as skipped, never reported as clean.");
    if (/(?:^|\n)\s*include\s+"/.test(text)) out.warnings.push("The pack includes other files. Argos does not follow includes, so those rules are missing.");
    var rx = /\$[A-Za-z0-9_]*\s*=\s*\/((?:[^\/\\\n]|\\.){1,2000})\/[a-z]*/g, risky = 0, long = 0;
    while ((m = rx.exec(text)) && out.regexes < LIM.regexes + 1) {
      out.regexes++; var body = m[1];
      if (body.length > LIM.regexLen) long++;
      if (/\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)[+*{]/.test(body) || /\.\*[^\/]{0,20}\.\*[^\/]{0,20}\.\*/.test(body)) risky++;
    }
    if (out.regexes > LIM.regexes) out.errors.push("More than " + LIM.regexes + " regular-expression strings.");
    if (long) out.errors.push(long + " regular expression" + (long === 1 ? " is" : "s are") + " longer than " + LIM.regexLen + " characters.");
    if (risky) out.warnings.push(risky + " regular expression" + (risky === 1 ? "" : "s") + " may be slow on some input (nested repeats or several .* in a row). Argos runs packs in a background worker, so the page stays usable, but a scan can take long.");
    var au = /(?:author|source|reference|description)\s*=\s*"([^"\n]{1,160})"/i.exec(text); if (au) out.meta.hint = au[1];
    return out;
  }

  /* the decision: can this text be loaded, given an optional pinned hash? requirePin is true for downloads. */
  function check(text, o) {
    o = o || {}; var expected = normHash(o.expected);
    return sha256Hex(text).then(function (sha) {
      var v = vet(text), r = { sha256: sha, pinned: !!expected, matched: expected ? expected === sha : null, vet: v, ok: false, error: "" };
      if (!sha) { r.error = "This browser cannot compute SHA-256, so the pack cannot be verified."; return r; }
      if (o.requirePin && !expected) { r.error = "A downloaded pack needs the SHA-256 you expect. Paste it into the hash box (get it from the pack's author through a channel other than the download itself). The hash of what arrived is shown so you can compare."; return r; }
      if (o.expected && !expected) { r.error = "That is not a SHA-256 (it should be 64 hex digits)."; return r; }
      if (expected && expected !== sha) { r.error = "Hash mismatch. Expected " + expected + " but the pack is " + sha + ". It was not loaded."; return r; }
      if (v.errors.length) { r.error = v.errors[0]; return r; }
      r.ok = true; return r;
    });
  }
  return { check: check, vet: vet, checkUrl: checkUrl, normHash: normHash, sha256Hex: sha256Hex, LIMITS: LIM };
});
