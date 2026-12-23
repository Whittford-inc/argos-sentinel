/* Fuzzy hash for the Argos static analyzer: a context-triggered piecewise hash in the ssdeep (spamsum) format, so the
   values can be compared with other ssdeep tools. Dependency-free; reads bytes only.
   Algorithm: spamsum by Andrew Tridgell (the basis of ssdeep). This is an independent JavaScript implementation. */
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory();
  else { root.ArgosAnalyzeParts = root.ArgosAnalyzeParts || {}; root.ArgosAnalyzeParts.fuzzy = factory(); }
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";
  var MIN_BS = 3, LEN = 64, WIN = 7, HASH_INIT = 0x27;
  var B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  var F = [0x00, 0x13, 0x26, 0x39, 0x0c, 0x1f, 0x32, 0x05, 0x18, 0x2b, 0x3e, 0x11, 0x24, 0x37, 0x0a, 0x1d, 0x30, 0x03, 0x16, 0x29, 0x3c, 0x0f, 0x22, 0x35, 0x08, 0x1b, 0x2e, 0x01, 0x14, 0x27, 0x3a, 0x0d,
    0x20, 0x33, 0x06, 0x19, 0x2c, 0x3f, 0x12, 0x25, 0x38, 0x0b, 0x1e, 0x31, 0x04, 0x17, 0x2a, 0x3d, 0x10, 0x23, 0x36, 0x09, 0x1c, 0x2f, 0x02, 0x15, 0x28, 0x3b, 0x0e, 0x21, 0x34, 0x07, 0x1a, 0x2d];
  /* next block hash = F[previous] xor (byte & 63): a 6-bit FNV-style step */
  function step(h, b) { return F[h] ^ (b & 63); }

  /* hash up to 'limit' bytes (default 64 MB) so a huge file cannot freeze the page */
  function hash(u8, limit) {
    limit = limit || 64 * 1024 * 1024; var n = Math.min(u8.length, limit);
    if (n < 4096 && n < 1) return "3::";
    var bs = MIN_BS; while (bs * LEN < n) bs *= 2;
    for (;;) {
      var win = new Int32Array(WIN), h1 = 0, h2 = 0, h3 = 0, k = 0, bh1 = HASH_INIT, bh2 = HASH_INIT, s1 = "", s2 = "", l1 = "", l2 = "", rh = 0;
      for (var i = 0; i < n; i++) {
        var b = u8[i]; bh1 = step(bh1, b); bh2 = step(bh2, b);
        h2 = (h2 - h1 + WIN * b) | 0; h1 = (h1 + b - win[k]) | 0; win[k] = b; k = k + 1 === WIN ? 0 : k + 1;
        h3 = ((h3 << 5) ^ b) >>> 0; rh = ((h1 + h2 + h3) >>> 0);
        if (rh % bs === bs - 1) {
          l1 = B64[bh1]; if (s1.length < LEN - 1) { s1 += B64[bh1]; bh1 = HASH_INIT; l1 = ""; }
          if (rh % (bs * 2) === bs * 2 - 1) { l2 = B64[bh2]; if (s2.length < (LEN >> 1) - 1) { s2 += B64[bh2]; bh2 = HASH_INIT; l2 = ""; } }
        }
      }
      if (bs > MIN_BS && s1.length < (LEN >> 1)) { bs = bs >> 1; continue; }
      if (rh !== 0) { s1 += B64[bh1]; s2 += B64[bh2]; } else { s1 += l1; s2 += l2; }
      return bs + ":" + s1 + ":" + s2;
    }
  }

  function strip(s) { var r = s.slice(0, 3); for (var i = 3; i < s.length; i++) if (s[i] !== s[i - 1] || s[i] !== s[i - 2] || s[i] !== s[i - 3]) r += s[i]; return r; }
  function lev(s, t) {
    if (s === t) return 0; if (!s.length) return t.length; if (!t.length) return s.length;
    var v0 = [], v1 = [], i, j; for (i = 0; i <= t.length; i++) v0[i] = i;
    for (i = 0; i < s.length; i++) { v1[0] = i + 1; for (j = 0; j < t.length; j++) { var c = s[i] === t[j] ? 0 : 1; v1[j + 1] = Math.min(v1[j] + 1, v0[j + 1] + 1, v0[j] + c); } for (j = 0; j <= t.length; j++) v0[j] = v1[j]; }
    return v1[t.length];
  }
  function common7(a, b) { if (a.length < WIN || b.length < WIN) return false; var seen = {}, i; for (i = 0; i + WIN <= a.length; i++) seen[a.substr(i, WIN)] = 1; for (i = 0; i + WIN <= b.length; i++) if (seen[b.substr(i, WIN)]) return true; return false; }
  function scoreStr(a, b, bs) {
    if (!common7(a, b)) return 0;
    var sc = lev(a, b); sc = Math.floor(sc * LEN / (a.length + b.length)); sc = Math.floor(100 * sc / LEN); sc = 100 - sc;
    var cap = Math.floor(bs / MIN_BS) * Math.min(a.length, b.length); return sc > cap ? cap : sc;
  }
  /* 0 to 100: how similar two fuzzy hashes are (0 means no evidence of similarity) */
  function compare(x, y) {
    var p = String(x).split(":"), q = String(y).split(":"); if (p.length !== 3 || q.length !== 3) return 0;
    var b1 = parseInt(p[0], 10), b2 = parseInt(q[0], 10); if (!(b1 > 0) || !(b2 > 0)) return 0;
    if (b1 !== b2 && b1 !== b2 * 2 && b2 !== b1 * 2) return 0;
    var a1 = strip(p[1]), a2 = strip(p[2]), c1 = strip(q[1]), c2 = strip(q[2]);
    if (b1 === b2 && a1 === c1) return 100;
    if (b1 === b2) return Math.max(scoreStr(a1, c1, b1), scoreStr(a2, c2, b2 * 2));
    if (b1 === b2 * 2) return scoreStr(a1, c2, b1);
    return scoreStr(a2, c1, b2);
  }
  return { hash: hash, compare: compare };
});
