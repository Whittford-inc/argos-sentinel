/* Argos Sentinel static analyzer engine. Dependency-free, runs in the browser and in Node (for tests).
   It only READS bytes and text. It never executes, evaluates or loads any sample.
   Static analysis is triage, not a verdict: false positives happen, and packed or heavily obfuscated samples are missed.
   Rules live in analyze_rules.json (readable, extendable). */
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory();
  else root.ArgosAnalyze = factory();
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";
  var SEV = ["info", "low", "medium", "high", "critical"];
  var VERSION = "1.1";
  /* plug-in points: the extra modules (formats, YARA rules, fuzzy hash, score explanation) register here */
  var EXT = { fam: {}, all: [], text: [], summary: [], md: [] };
  function use(o) { Object.keys(o).forEach(function (k) { if (k === "*") EXT.all.push(o[k]); else if (k === "$text") EXT.text.push(o[k]); else if (k === "$summary") EXT.summary.push(o[k]); else if (k === "$md") EXT.md.push(o[k]); else (EXT.fam[k] = EXT.fam[k] || []).push(o[k]); }); }
  function runExt(fam, u8, res, cfg, opts) {
    var list = (EXT.fam[fam] || []).concat(EXT.all), p = Promise.resolve();
    list.forEach(function (fn) { p = p.then(function () { return fn(u8, res, cfg, opts || {}); }).catch(function (err) { res.notes.push("One extra check failed and was skipped (" + (err && err.message || err) + ")."); }); });
    return p;
  }

  /* ---------- helpers ---------- */
  function hex(u8) { var s = ""; for (var i = 0; i < u8.length; i++) s += (u8[i] < 16 ? "0" : "") + u8[i].toString(16); return s; }
  function latin1(u8, s, e) {
    s = s || 0; e = e == null ? u8.length : e; var out = [];
    for (var i = s; i < e; i += 8192) out.push(String.fromCharCode.apply(null, u8.subarray(i, Math.min(e, i + 8192))));
    return out.join("");
  }
  function utf8(u8) { try { return new TextDecoder("utf-8").decode(u8); } catch (e) { return latin1(u8); } }
  function toU8(x) { return x instanceof Uint8Array ? x : new Uint8Array(x); }
  function uniq(a) { var s = {}, o = []; a.forEach(function (x) { if (!s[x]) { s[x] = 1; o.push(x); } }); return o; }
  function iso(sec) { try { return new Date(sec * 1000).toISOString().replace(".000Z", "Z"); } catch (e) { return ""; } }

  /* ---------- hashes ---------- */
  function md5(u8) {
    var K = [], S = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21], i;
    for (i = 0; i < 64; i++) K[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296) | 0;
    var a0 = 0x67452301, b0 = 0xefcdab89 | 0, c0 = 0x98badcfe | 0, d0 = 0x10325476, M = new Int32Array(16);
    function blk() {
      var A = a0, B = b0, C = c0, D = d0, F, g, t;
      for (var i = 0; i < 64; i++) {
        if (i < 16) { F = (B & C) | (~B & D); g = i; } else if (i < 32) { F = (D & B) | (~D & C); g = (5 * i + 1) & 15; }
        else if (i < 48) { F = B ^ C ^ D; g = (3 * i + 5) & 15; } else { F = C ^ (B | ~D); g = (7 * i) & 15; }
        F = (F + A + K[i] + M[g]) | 0; A = D; D = C; C = B; t = S[(i >> 4) * 4 + (i & 3)];
        B = (B + ((F << t) | (F >>> (32 - t)))) | 0;
      }
      a0 = (a0 + A) | 0; b0 = (b0 + B) | 0; c0 = (c0 + C) | 0; d0 = (d0 + D) | 0;
    }
    var n = u8.length, full = n >> 6, o, j;
    for (i = 0; i < full; i++) { o = i << 6; for (j = 0; j < 16; j++, o += 4) M[j] = u8[o] | (u8[o + 1] << 8) | (u8[o + 2] << 16) | (u8[o + 3] << 24); blk(); }
    var rem = n - (full << 6), tail = new Uint8Array(rem < 56 ? 64 : 128);
    for (i = 0; i < rem; i++) tail[i] = u8[(full << 6) + i];
    tail[rem] = 0x80;
    var bits = n * 8, tl = tail.length; tail[tl - 8] = bits & 255; tail[tl - 7] = (bits >>> 8) & 255; tail[tl - 6] = (bits >>> 16) & 255; tail[tl - 5] = (bits >>> 24) & 255;
    tail[tl - 4] = Math.floor(n / 536870912) & 255; tail[tl - 3] = Math.floor(n / 137438953472) & 255;
    for (var b = 0; b < tl; b += 64) { o = b; for (j = 0; j < 16; j++, o += 4) M[j] = tail[o] | (tail[o + 1] << 8) | (tail[o + 2] << 16) | (tail[o + 3] << 24); blk(); }
    var out = new Uint8Array(16);
    [a0, b0, c0, d0].forEach(function (w, k) { for (var q = 0; q < 4; q++) out[k * 4 + q] = (w >>> (8 * q)) & 255; });
    return hex(out);
  }
  function subtle() { var c = (typeof globalThis !== "undefined" && globalThis.crypto) || (typeof self !== "undefined" && self.crypto); return c && c.subtle; }
  function sha(algo, u8) {
    var s = subtle(); if (!s) return Promise.resolve("");
    return s.digest(algo, u8).then(function (b) { return hex(new Uint8Array(b)); });
  }
  function hashAll(u8) {
    return Promise.all([sha("SHA-1", u8), sha("SHA-256", u8)]).then(function (r) { return { md5: md5(u8), sha1: r[0], sha256: r[1] }; });
  }
  /* FNV-1a 32-bit over UTF-8, shard = low byte as 2 hex digits (same as lookup.html and the ARGOS-Data shards) */
  function fnv(s) { var b = new TextEncoder().encode(s), h = 0x811C9DC5; for (var i = 0; i < b.length; i++) { h ^= b[i]; h = Math.imul(h, 0x01000193) >>> 0; } return h >>> 0; }
  function shard(v) { return ("0" + (fnv(v) & 255).toString(16)).slice(-2); }

  /* ---------- entropy ---------- */
  function entropy(u8, s, e) {
    s = s || 0; e = e == null ? u8.length : e; var n = e - s; if (n <= 0) return 0;
    var c = new Uint32Array(256), i; for (i = s; i < e; i++) c[u8[i]]++;
    var h = 0; for (i = 0; i < 256; i++) if (c[i]) { var p = c[i] / n; h -= p * Math.log2(p); }
    return Math.round(h * 1000) / 1000;
  }
  function entropyMap(u8, n) {
    n = n || 48; var m = [], len = u8.length; if (!len) return m;
    var step = Math.max(1, Math.ceil(len / n)); for (var o = 0; o < len; o += step) m.push(entropy(u8, o, Math.min(len, o + step))); return m;
  }

  /* ---------- file type by magic bytes ---------- */
  function startsWith(u8, arr, off) { off = off || 0; if (u8.length < off + arr.length) return false; for (var i = 0; i < arr.length; i++) if (u8[off + i] !== arr[i]) return false; return true; }
  function asc(s) { var a = []; for (var i = 0; i < s.length; i++) a.push(s.charCodeAt(i)); return a; }
  function textRatio(u8) {
    var n = Math.min(u8.length, 8192), ok = 0; if (!n) return 1;
    for (var i = 0; i < n; i++) { var c = u8[i]; if (c === 9 || c === 10 || c === 13 || (c >= 32 && c < 127) || c >= 128) ok++; else if (c === 0) { ok -= 2; } }
    var z = 0; for (i = 0; i < n; i++) if (u8[i] === 0) z++;
    if (z > n * 0.02) return 0;
    return Math.max(0, ok) / n;
  }
  function detectType(u8, name) {
    var ext = ((name || "").split(".").pop() || "").toLowerCase(), t;
    function r(type, desc, family) { return { type: type, desc: desc, family: family, ext: ext }; }
    if (u8.length === 0) return r("empty", "Empty file", "other");
    if (startsWith(u8, [0x4d, 0x5a])) return r("pe", "Windows executable (MZ/PE)", "pe");
    if (startsWith(u8, [0x7f, 0x45, 0x4c, 0x46])) return r("elf", "ELF executable (Linux/Unix)", "elf");
    if (startsWith(u8, [0xcf, 0xfa, 0xed, 0xfe]) || startsWith(u8, [0xce, 0xfa, 0xed, 0xfe]) || startsWith(u8, [0xfe, 0xed, 0xfa, 0xcf]) || startsWith(u8, [0xfe, 0xed, 0xfa, 0xce])) return r("macho", "Mach-O executable (macOS/iOS)", "macho");
    if (startsWith(u8, [0xca, 0xfe, 0xba, 0xbe])) {
      var cnt = (u8[4] << 24 | u8[5] << 16 | u8[6] << 8 | u8[7]) >>> 0;
      if (cnt > 0 && cnt < 20 && u8.length > 8 + cnt * 20 && u8[3] === 0xbe && (u8[6] === 0 && u8[7] < 20)) return r("macho-fat", "Mach-O universal (fat) binary", "macho");
      return r("java-class", "Java class file", "other");
    }
    if (startsWith(u8, [0x25, 0x50, 0x44, 0x46, 0x2d])) return r("pdf", "PDF document", "pdf");
    if (startsWith(u8, [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1])) return r("ole", "OLE compound file (legacy Office, MSI or similar)", "ole");
    if (startsWith(u8, [0x50, 0x4b, 3, 4]) || startsWith(u8, [0x50, 0x4b, 5, 6]) || startsWith(u8, [0x50, 0x4b, 7, 8])) return r("zip", "ZIP archive (or Office/JAR/APK package)", "zip");
    if (startsWith(u8, asc("Rar!\x1a\x07"))) return r("rar", "RAR archive", "archive");
    if (startsWith(u8, [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c])) return r("7z", "7-Zip archive", "archive");
    if (startsWith(u8, [0x1f, 0x8b])) return r("gzip", "gzip compressed data", "archive");
    if (startsWith(u8, asc("BZh"))) return r("bzip2", "bzip2 compressed data", "archive");
    if (startsWith(u8, [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00])) return r("xz", "xz compressed data", "archive");
    if (startsWith(u8, asc("MSCF"))) return r("cab", "Microsoft Cabinet archive", "archive");
    if (startsWith(u8, asc("ustar"), 257)) return r("tar", "tar archive", "archive");
    if (startsWith(u8, asc("CD001"), 0x8001)) return r("iso", "ISO 9660 disk image", "archive");
    if (startsWith(u8, [0x4c, 0, 0, 0, 0x01, 0x14, 0x02, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46])) return r("lnk", "Windows shortcut (.lnk)", "lnk");
    if (startsWith(u8, [0xE4, 0x52, 0x5C, 0x7B, 0x8C, 0xD8, 0xA7, 0x4D, 0xAE, 0xB1, 0x53, 0x78, 0xD0, 0x29, 0x96, 0xD3])) return r("onenote", "Microsoft OneNote section", "onenote");
    if (startsWith(u8, asc("{\\rt"))) return r("rtf", "Rich Text Format document", "rtf");
    if (startsWith(u8, [0x89, 0x50, 0x4e, 0x47])) return r("png", "PNG image", "media");
    if (startsWith(u8, [0xff, 0xd8, 0xff])) return r("jpeg", "JPEG image", "media");
    if (startsWith(u8, asc("GIF8"))) return r("gif", "GIF image", "media");
    if (startsWith(u8, asc("SQLite format 3"))) return r("sqlite", "SQLite database", "other");
    if (startsWith(u8, [0, 0x61, 0x73, 0x6d])) return r("wasm", "WebAssembly module", "other");
    if (startsWith(u8, asc("dex\n"))) return r("dex", "Android Dalvik executable", "other");
    if (startsWith(u8, [0xef, 0xbb, 0xbf]) || startsWith(u8, [0xff, 0xfe]) || startsWith(u8, [0xfe, 0xff])) { if (textRatio(u8.subarray(2)) > 0.9 || startsWith(u8, [0xff, 0xfe]) || startsWith(u8, [0xfe, 0xff])) return r("text", "Text (with byte-order mark)", "text"); }
    if (startsWith(u8, asc("#!"))) return r("script", "Script with interpreter line", "text");
    if (textRatio(u8) > 0.93) {
      var head = latin1(u8, 0, Math.min(u8.length, 4096));
      if (/<\?php/i.test(head)) return r("php", "PHP source", "text");
      if (/<hta:application\b/i.test(head)) return r("hta", "HTML Application (HTA): runs with full user rights", "text");
      if (/<(?:html|!doctype html|script)\b/i.test(head)) return r("html", "HTML document", "text");
      return r("text", "Text or source code", "text");
    }
    return r("unknown", "Unknown binary data", "other");
  }

  /* ---------- strings ---------- */
  function extractStrings(u8, min) {
    min = min || 5; var out = [], i = 0, n = u8.length, s;
    var cap = 300000;
    while (i < n && out.length < cap) {
      var c = u8[i];
      if ((c >= 32 && c < 127) || c === 9) { s = i; while (i < n && ((u8[i] >= 32 && u8[i] < 127) || u8[i] === 9)) i++; if (i - s >= min) out.push({ s: latin1(u8, s, Math.min(i, s + 4096)), o: s, e: "a" }); }
      else i++;
    }
    i = 0;
    while (i < n - 1 && out.length < cap * 1.5) {
      if (u8[i + 1] === 0 && ((u8[i] >= 32 && u8[i] < 127) || u8[i] === 9)) {
        s = i; var chars = [];
        while (i < n - 1 && u8[i + 1] === 0 && ((u8[i] >= 32 && u8[i] < 127) || u8[i] === 9) && chars.length < 4096) { chars.push(u8[i]); i += 2; }
        if (chars.length >= min) out.push({ s: String.fromCharCode.apply(null, chars), o: s, e: "w" });
      } else i++;
    }
    return out;
  }

  /* ---------- IOC extraction ---------- */
  function refang(t) {
    return String(t).replace(/hxxp(s?):\/\//gi, "http$1://").replace(/\[\.\]|\(\.\)|\[dot\]|\(dot\)/gi, ".").replace(/\[:\]/g, ":").replace(/\[@\]|\[at\]/gi, "@").replace(/\[:\/\/\]/g, "://");
  }
  function isPrivateIp(ip) {
    var p = ip.split(".").map(Number);
    return p[0] === 10 || p[0] === 127 || p[0] === 0 || (p[0] === 169 && p[1] === 254) || (p[0] === 172 && p[1] >= 16 && p[1] <= 31) || (p[0] === 192 && p[1] === 168) || p[0] >= 224 || (p[0] === 100 && p[1] >= 64 && p[1] <= 127) || (p[0] === 192 && p[1] === 0 && p[2] === 2) || (p[0] === 198 && p[1] === 51 && p[2] === 100) || (p[0] === 203 && p[1] === 0 && p[2] === 113);
  }
  function extractIOCs(text, cfg, o) {
    o = o || {}; var ic = (cfg && cfg.ioc) || { tlds: [], skip_domains: [] };
    var tld = {}, skip = {}; (ic.tlds || []).forEach(function (t) { tld[t] = 1; }); (ic.skip_domains || []).forEach(function (t) { skip[t] = 1; });
    text = refang(text); var res = { urls: [], ips: [], domains: [], emails: [], cves: [], hashes: [] }, m, set;
    function add(k, v) { if (res[k].length < 1000) res[k].push(v); }
    var re = /\b(?:https?|ftp):\/\/[^\s"'<>\\^`{}|)\]]{4,300}/gi;
    while ((m = re.exec(text))) { var u = m[0].replace(/[.,;:!?]+$/, ""); add("urls", u); }
    re = /(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\d]|\.\d)/g;
    while ((m = re.exec(text))) add("ips", m[0]);
    re = /[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,24}\b/g;
    while ((m = re.exec(text))) add("emails", m[0].toLowerCase());
    var dom = function (d) {
      d = d.toLowerCase().replace(/\.$/, ""); var parts = d.split("."); if (parts.length < 2 || d.length < 4 || d.length > 253) return;
      if (!tld[parts[parts.length - 1]]) return; if (skip[d]) return;
      for (var i = 0; i < parts.length; i++) if (!parts[i] || parts[i].length > 63) return;
      if (/^\d+(\.\d+)+$/.test(d)) return; if (skip[parts.slice(-2).join(".")]) return; add("domains", d);
    };
    re = /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b/gi;
    while ((m = re.exec(text))) { var pre = text.charAt(m.index - 1); if (pre === "@" || pre === "/" && false) continue; dom(m[0]); }
    res.urls.forEach(function (u) { var h = /^[a-z]+:\/\/(?:[^@\/]*@)?([^\/:?#]+)/i.exec(u); if (h && !/^\d+\.\d+\.\d+\.\d+$/.test(h[1])) dom(h[1]); });
    res.emails.forEach(function (e) { dom(e.split("@")[1]); });
    re = /\bCVE-\d{4}-\d{4,7}\b/gi; while ((m = re.exec(text))) add("cves", m[0].toUpperCase());
    re = /\b[a-f0-9]{64}\b|\b[a-f0-9]{40}\b|\b[a-f0-9]{32}\b/gi; while ((m = re.exec(text))) add("hashes", m[0].toLowerCase());
    Object.keys(res).forEach(function (k) { res[k] = uniq(res[k]).sort(); });
    res.ips = res.ips.filter(function (ip) { return o.keepPrivate || !isPrivateIp(ip); });
    return res;
  }
  function mergeIocs(a, b) {
    Object.keys(b).forEach(function (k) { a[k] = uniq((a[k] || []).concat(b[k])).sort().slice(0, 1000); }); return a;
  }
  function defangOne(v, kind) {
    if (kind === "urls") return v.replace(/^http/i, "hxxp").replace(/^(\w+:\/\/)([^\/?#]+)/, function (_, p, h) { return p + h.replace(/\./g, "[.]"); });
    if (kind === "emails") return v.replace("@", "[@]").replace(/\./g, "[.]");
    if (kind === "ips" || kind === "domains") return v.replace(/\./g, "[.]");
    return v;
  }
  function defangList(iocs) {
    var out = []; ["urls", "ips", "domains", "emails", "cves", "hashes"].forEach(function (k) { (iocs[k] || []).forEach(function (v) { out.push(defangOne(v, k)); }); }); return out;
  }

  /* ---------- inflate (read-only decompression for inspecting archive members) ---------- */
  function inflate(u8, fmt, limit) {
    limit = limit || 8 * 1024 * 1024;
    if (typeof DecompressionStream === "function") {
      return new Promise(function (resolve) {
        try {
          var ds = new DecompressionStream(fmt), w = ds.writable.getWriter(), rd = ds.readable.getReader(), chunks = [], total = 0;
          w.write(u8).then(function () { return w.close(); }).catch(function () { });
          (function pump() {
            rd.read().then(function (r) {
              if (r.done) { resolve(cat(chunks, total)); return; }
              chunks.push(r.value); total += r.value.length;
              if (total > limit) { try { rd.cancel(); } catch (e) { } resolve(cat(chunks, total)); return; }
              pump();
            }).catch(function () { resolve(chunks.length ? cat(chunks, total) : null); });
          })();
        } catch (e) { resolve(null); }
      });
    }
    try {
      if (typeof require === "function") {
        var z = require("zlib"), b = fmt === "deflate-raw" ? z.inflateRawSync(Buffer.from(u8), { maxOutputLength: limit }) : z.inflateSync(Buffer.from(u8), { maxOutputLength: limit });
        return Promise.resolve(new Uint8Array(b));
      }
    } catch (e) { }
    return Promise.resolve(null);
    function cat(ch, t) { var o = new Uint8Array(Math.min(t, limit)), p = 0; ch.forEach(function (c) { if (p < o.length) { var s = c.subarray(0, o.length - p); o.set(s, p); p += s.length; } }); return o; }
  }

  /* ---------- PE ---------- */
  var MACHINES = { 0x14c: "x86 (i386)", 0x8664: "x64 (AMD64)", 0x1c0: "ARM", 0x1c4: "ARMv7 Thumb", 0xaa64: "ARM64", 0x200: "Itanium", 0x5064: "RISC-V" };
  var SUBSYS = { 1: "Native", 2: "Windows GUI", 3: "Windows console", 5: "OS/2 console", 7: "POSIX console", 9: "Windows CE", 10: "EFI application", 11: "EFI boot driver", 14: "Xbox" };
  function parsePE(u8, cfg) {
    var n = u8.length, dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength), r = { ok: false, sections: [], imports: [], hints: [], notes: [] };
    if (n < 0x40) return r; var lfa = dv.getUint32(0x3c, true);
    if (lfa < 0x40 || lfa + 24 > n || dv.getUint32(lfa, true) !== 0x4550) { r.notes.push("MZ header without a valid PE header (DOS program, damaged or truncated file)."); return r; }
    var co = lfa + 4, nsec = dv.getUint16(co + 2, true), ts = dv.getUint32(co + 4, true), osz = dv.getUint16(co + 16, true), chr = dv.getUint16(co + 18, true), oo = co + 20;
    if (oo + osz > n) { r.notes.push("Optional header is truncated."); return r; }
    r.ok = true; r.machine = MACHINES[dv.getUint16(co, true)] || "0x" + dv.getUint16(co, true).toString(16);
    r.timestamp = ts; r.compiled = ts ? iso(ts) : ""; r.dll = !!(chr & 0x2000); r.exe = !!(chr & 0x2);
    var magic = dv.getUint16(oo, true), is64 = magic === 0x20b; r.bits = is64 ? 64 : 32;
    r.entryRva = dv.getUint32(oo + 16, true); r.imageBase = is64 ? "0x" + dv.getUint32(oo + 28, true).toString(16).padStart(8, "0") + dv.getUint32(oo + 24, true).toString(16).padStart(8, "0") : "0x" + dv.getUint32(oo + 28, true).toString(16);
    r.subsystem = SUBSYS[dv.getUint16(oo + 68, true)] || String(dv.getUint16(oo + 68, true));
    var ddOff = oo + (is64 ? 112 : 96), nd = Math.min(16, dv.getUint32(oo + (is64 ? 108 : 92), true)), dirs = [];
    for (var i = 0; i < nd && ddOff + i * 8 + 8 <= n; i++) dirs.push({ rva: dv.getUint32(ddOff + i * 8, true), size: dv.getUint32(ddOff + i * 8 + 4, true) });
    var so = oo + osz, secs = r.sections; if (nsec > 96) { r.notes.push("Unusual section count: " + nsec); nsec = 96; }
    for (i = 0; i < nsec; i++) {
      var p = so + i * 40; if (p + 40 > n) break; var nm = latin1(u8, p, p + 8).replace(/\0+$/, ""), c = dv.getUint32(p + 36, true);
      var s = { name: nm, vsize: dv.getUint32(p + 8, true), vaddr: dv.getUint32(p + 12, true), rawSize: dv.getUint32(p + 16, true), rawPtr: dv.getUint32(p + 20, true), chars: c };
      s.flags = (c & 0x40000000 ? "R" : "-") + (c & 0x80000000 ? "W" : "-") + (c & 0x20000000 ? "X" : "-"); s.exec = !!(c & 0x20000000); s.write = !!(c & 0x80000000); s.code = !!(c & 0x20);
      var st = s.rawPtr, en = Math.min(n, s.rawPtr + s.rawSize); s.entropy = (st < n && en > st) ? entropy(u8, st, en) : 0; s.outOfFile = s.rawPtr > n || s.rawPtr + s.rawSize > n; secs.push(s);
    }
    function rva2off(rva) {
      for (var k = 0; k < secs.length; k++) { var s = secs[k], span = Math.max(s.vsize, s.rawSize); if (rva >= s.vaddr && rva < s.vaddr + span) { var o = rva - s.vaddr + s.rawPtr; return o < n ? o : -1; } }
      return rva < n && rva < (secs[0] ? secs[0].vaddr : 0x1000) ? rva : -1;
    }
    function cstr(o) { if (o < 0 || o >= n) return ""; var e = o; while (e < n && u8[e] !== 0 && e - o < 256) e++; var s = latin1(u8, o, e); return /^[\x20-\x7e]+$/.test(s) ? s : ""; }
    var es = null; for (i = 0; i < secs.length; i++) if (r.entryRva >= secs[i].vaddr && r.entryRva < secs[i].vaddr + Math.max(secs[i].vsize, secs[i].rawSize)) es = i;
    r.entrySection = es == null ? "" : secs[es].name; r.entryIndex = es;
    if (dirs[14] && dirs[14].rva) { r.dotnet = true; r.clrRva = dirs[14].rva; r.clrSize = dirs[14].size; }
    if (dirs[4] && dirs[4].size) { r.signature = true; r.signatureSize = dirs[4].size; r.signatureOffset = dirs[4].rva; } else r.signature = false;
    if (dirs[0] && dirs[0].rva) { var eo = rva2off(dirs[0].rva); if (eo > 0 && eo + 40 <= n) r.exports = dv.getUint32(eo + 24, true); }
    var ipo = dirs[1] && dirs[1].rva ? rva2off(dirs[1].rva) : -1, total = 0, ih = [];
    if (ipo >= 0) {
      for (var k = 0; k < 600; k++) {
        var d = ipo + k * 20; if (d + 20 > n) break; var oft = dv.getUint32(d, true), nmr = dv.getUint32(d + 12, true), ft = dv.getUint32(d + 16, true); if (!oft && !nmr && !ft) break;
        var dn = cstr(rva2off(nmr)), th = rva2off(oft || ft), fl = []; if (!dn || th < 0) continue;
        for (var j = 0; j < 6000; j++) {
          var q = th + j * (is64 ? 8 : 4); if (q + (is64 ? 8 : 4) > n) break; var lo = dv.getUint32(q, true), hi = is64 ? dv.getUint32(q + 4, true) : 0; if (!lo && !hi) break;
          var ord = is64 ? (hi & 0x80000000) : (lo & 0x80000000);
          if (ord) fl.push("ord" + (lo & 0xffff)); else { var f = cstr(rva2off(lo & 0x7fffffff) + 2); if (f) fl.push(f); }
        }
        r.imports.push({ dll: dn, funcs: fl }); total += fl.length;
        var base = dn.toLowerCase(), ext = base.split(".").pop(); if (["dll", "ocx", "sys"].indexOf(ext) > -1) base = base.slice(0, -(ext.length + 1));
        fl.forEach(function (f) { ih.push(base + "." + f.toLowerCase()); });
      }
    }
    r.importCount = total; if (ih.length) r.imphash = md5(new TextEncoder().encode(ih.join(",")));
    var maxEnd = 0; secs.forEach(function (s) { if (s.rawPtr + s.rawSize > maxEnd && s.rawPtr < n) maxEnd = s.rawPtr + s.rawSize; });
    var ovEnd = r.signature && r.signatureOffset > maxEnd ? r.signatureOffset : n;
    if (ovEnd > maxEnd + 0 && maxEnd > 0) { r.overlay = { offset: maxEnd, size: ovEnd - maxEnd, entropy: entropy(u8, maxEnd, Math.min(ovEnd, maxEnd + 8 * 1024 * 1024)) }; if (r.overlay.size <= 0) r.overlay = null; }
    /* hints */
    var ps = cfg.packer_sections || {}, th2 = cfg.entropy || { packed: 7.2 };
    secs.forEach(function (s) {
      var key = s.name.toLowerCase(); if (ps[key]) r.hints.push({ id: "pe_packer_section", packer: ps[key], section: s.name });
      if (s.entropy >= th2.packed && s.rawSize >= 2048) r.hints.push({ id: "pe_high_entropy_section", section: s.name, entropy: s.entropy });
      if (s.exec && s.write) r.hints.push({ id: "pe_rwx_section", section: s.name });
      if (s.exec && s.rawSize === 0 && s.vsize > 0x1000) r.hints.push({ id: "pe_virtual_only_exec", section: s.name, vsize: s.vsize });
      if (!/^[\x21-\x7e.]+$/.test(s.name)) r.hints.push({ id: "pe_odd_section_name", section: s.name || "(empty)" });
      if (s.outOfFile) r.hints.push({ id: "pe_section_outside", section: s.name });
    });
    if (!r.dotnet && r.importCount <= 6 && secs.length) r.hints.push({ id: "pe_few_imports", count: r.importCount });
    if (es != null && es === secs.length - 1 && secs.length > 1) r.hints.push({ id: "pe_entry_last_section", section: secs[es].name });
    if (es == null && r.entryRva) r.hints.push({ id: "pe_entry_outside", rva: r.entryRva });
    if (r.overlay && r.overlay.size >= 4096 && r.overlay.entropy >= th2.packed) r.hints.push({ id: "pe_overlay_entropy", size: r.overlay.size, entropy: r.overlay.entropy });
    if (!ts && !r.dotnet) r.hints.push({ id: "pe_timestamp_zero" });
    else if (ts * 1000 > Date.now() + 86400000) r.hints.push({ id: "pe_timestamp_future", date: iso(ts) });
    else if (ts && ts < 694224000) r.hints.push({ id: "pe_timestamp_old", date: iso(ts) });
    return r;
  }

  /* ---------- ELF / Mach-O ---------- */
  var ELFT = { 1: "relocatable", 2: "executable", 3: "shared object / PIE", 4: "core dump" };
  var ELFM = { 3: "x86", 8: "MIPS", 20: "PowerPC", 21: "PowerPC64", 40: "ARM", 62: "x86-64", 183: "AArch64", 243: "RISC-V", 21: "PowerPC64" };
  function parseELF(u8) {
    var n = u8.length, r = { ok: false, sections: [], hints: [] }; if (n < 52) return r;
    var is64 = u8[4] === 2, le = u8[5] !== 2, dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
    function g16(o) { return dv.getUint16(o, le); } function g32(o) { return dv.getUint32(o, le); }
    function g64(o) { return le ? g32(o) + g32(o + 4) * 4294967296 : g32(o + 4) + g32(o) * 4294967296; }
    r.ok = true; r.bits = is64 ? 64 : 32; r.endian = le ? "little" : "big"; r.type = ELFT[g16(16)] || String(g16(16)); r.machine = ELFM[g16(18)] || String(g16(18));
    r.osabi = u8[7]; r.entry = "0x" + (is64 ? g64(24) : g32(24)).toString(16);
    var shoff = is64 ? g64(40) : g32(32), shentsize = is64 ? g16(58) : g16(46), shnum = is64 ? g16(60) : g16(48), shstrndx = is64 ? g16(62) : g16(50), phnum = is64 ? g16(56) : g16(44);
    r.programHeaders = phnum; r.sectionCount = shnum;
    if (!shnum || !shoff || shoff + shnum * shentsize > n) { r.hints.push({ id: "elf_no_sections" }); return r; }
    var hd = [];
    for (var i = 0; i < Math.min(shnum, 120); i++) {
      var o = shoff + i * shentsize; if (o + shentsize > n) break;
      hd.push({ name: g32(o), type: g32(o + 4), off: is64 ? g64(o + 24) : g32(o + 16), size: is64 ? g64(o + 32) : g32(o + 20), flags: is64 ? g64(o + 8) : g32(o + 8) });
    }
    var so = hd[shstrndx], names = null; if (so && so.off + so.size <= n) names = u8.subarray(so.off, so.off + so.size);
    hd.forEach(function (h) {
      var nm = ""; if (names) { var e = h.name; while (e < names.length && names[e] !== 0) e++; nm = latin1(names, h.name, e); }
      var sec = { name: nm, size: h.size, offset: h.off, type: h.type, flags: (h.flags & 4 ? "X" : "-") + (h.flags & 1 ? "W" : "-"), entropy: (h.type !== 8 && h.off + h.size <= n && h.size > 0) ? entropy(u8, h.off, h.off + h.size) : 0 };
      r.sections.push(sec);
    });
    r.stripped = !r.sections.some(function (s) { return s.name === ".symtab"; });
    return r;
  }
  var MACHO_CPU = { 7: "x86", 0x01000007: "x86-64", 12: "ARM", 0x0100000c: "ARM64", 18: "PowerPC", 0x01000012: "PowerPC64" };
  var MACHO_FT = { 1: "object", 2: "executable", 3: "fixed VM library", 4: "core", 5: "preload", 6: "dynamic library", 7: "dynamic linker", 8: "bundle", 9: "dylib stub", 10: "debug symbols", 11: "kext" };
  function parseMachO(u8) {
    var n = u8.length, dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength), r = { ok: false, segments: [], dylibs: [], hints: [], archs: [] };
    var m = dv.getUint32(0, false), base = 0;
    if (m === 0xcafebabe) { var c = dv.getUint32(4, false); for (var a = 0; a < Math.min(c, 8); a++) { var o = 8 + a * 20; var cpu = dv.getUint32(o, false); r.archs.push(MACHO_CPU[cpu] || "cpu " + cpu); if (a === 0) base = dv.getUint32(o + 8, false); } r.fat = true; if (base + 32 > n) { r.ok = true; return r; } m = dv.getUint32(base, false); }
    var le = (m === 0xcefaedfe || m === 0xcffaedfe); if (!le && m !== 0xfeedface && m !== 0xfeedfacf) return r;
    var is64 = (m === 0xcffaedfe || m === 0xfeedfacf), g = function (o) { return dv.getUint32(base + o, le); };
    r.ok = true; r.bits = is64 ? 64 : 32; r.cpu = MACHO_CPU[g(4)] || String(g(4)); r.fileType = MACHO_FT[g(12)] || String(g(12)); r.ncmds = g(16); r.flags = g(24);
    var p = base + (is64 ? 32 : 28);
    for (var i = 0; i < Math.min(r.ncmds, 300); i++) {
      if (p + 8 > n) break; var cmd = dv.getUint32(p, le), sz = dv.getUint32(p + 4, le); if (sz < 8) break;
      if (cmd === 0x19 || cmd === 0x1) { var nm = latin1(u8, p + 8, p + 24).replace(/\0.*$/, ""), off = is64 ? dv.getUint32(p + 40, le) : dv.getUint32(p + 32, le), fs = is64 ? dv.getUint32(p + 48, le) : dv.getUint32(p + 36, le); r.segments.push({ name: nm, fileSize: fs, entropy: off + fs <= n && fs > 0 ? entropy(u8, base + off, base + off + fs) : 0 }); }
      else if (cmd === 0xc || cmd === 0x80000018 || cmd === 0xd) { var no = dv.getUint32(p + 8, le); r.dylibs.push(latin1(u8, p + no, Math.min(n, p + sz)).replace(/\0.*$/, "")); }
      else if (cmd === 0x1d) r.codeSignature = true;
      p += sz;
    }
    r.dylibs = r.dylibs.slice(0, 80); return r;
  }

  /* ---------- ZIP / OOXML ---------- */
  function parseZip(u8) {
    var n = u8.length, dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength), r = { ok: false, entries: [] };
    var e = -1, lim = Math.max(0, n - 65557);
    for (var i = n - 22; i >= lim; i--) if (u8[i] === 0x50 && u8[i + 1] === 0x4b && u8[i + 2] === 5 && u8[i + 3] === 6) { e = i; break; }
    if (e < 0) return r; var cnt = dv.getUint16(e + 10, true), cdoff = dv.getUint32(e + 16, true), p = cdoff;
    if (cdoff >= n) return r; r.ok = true;
    for (i = 0; i < cnt && i < 20000; i++) {
      if (p + 46 > n || dv.getUint32(p, true) !== 0x02014b50) break;
      var fl = dv.getUint16(p + 8, true), meth = dv.getUint16(p + 10, true), cs = dv.getUint32(p + 20, true), us = dv.getUint32(p + 24, true), nl = dv.getUint16(p + 28, true), el = dv.getUint16(p + 30, true), cl = dv.getUint16(p + 32, true), lho = dv.getUint32(p + 42, true);
      var nm = (fl & 0x800) ? utf8(u8.subarray(p + 46, p + 46 + nl)) : latin1(u8, p + 46, p + 46 + nl);
      r.entries.push({ name: nm, csize: cs, usize: us, method: meth, encrypted: !!(fl & 1), lho: lho }); p += 46 + nl + el + cl;
    }
    return r;
  }
  function zipRead(u8, ent, limit) {
    var dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength), o = ent.lho;
    if (o + 30 > u8.length || dv.getUint32(o, true) !== 0x04034b50 || ent.encrypted) return Promise.resolve(null);
    var start = o + 30 + dv.getUint16(o + 26, true) + dv.getUint16(o + 28, true), data = u8.subarray(start, start + ent.csize);
    if (ent.method === 0) return Promise.resolve(data.subarray(0, limit || 8e6));
    if (ent.method === 8) return inflate(data, "deflate-raw", limit);
    return Promise.resolve(null);
  }

  /* ---------- OLE compound files and VBA ---------- */
  function parseCFB(u8) {
    var n = u8.length, dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength), r = { ok: false, entries: [] };
    if (n < 512) return r; var ss = 1 << dv.getUint16(30, true), mss = 1 << dv.getUint16(32, true); if (ss !== 512 && ss !== 4096) return r;
    var nFat = dv.getUint32(44, true), dirStart = dv.getUint32(48, true), miniCut = dv.getUint32(56, true), miniStart = dv.getUint32(60, true), nMini = dv.getUint32(64, true), difStart = dv.getUint32(68, true), nDif = dv.getUint32(72, true);
    function sec(i) { return 512 + i * ss <= n - 0 && (ss === 512 ? 512 : ss) + i * ss <= n ? (ss === 512 ? 512 : ss) + i * ss : -1; }
    var hdrSize = ss === 512 ? 512 : ss; function so(i) { var o = hdrSize + i * ss; return o + ss <= n ? o : -1; }
    var fatSecs = []; for (var i = 0; i < 109 && fatSecs.length < nFat; i++) { var v = dv.getUint32(76 + i * 4, true); if (v < 0xfffffffa) fatSecs.push(v); }
    var d = difStart, guard = 0; while (d < 0xfffffffa && nDif-- > 0 && guard++ < 200) { var o = so(d); if (o < 0) break; for (i = 0; i < ss / 4 - 1 && fatSecs.length < nFat; i++) { v = dv.getUint32(o + i * 4, true); if (v < 0xfffffffa) fatSecs.push(v); } d = dv.getUint32(o + ss - 4, true); }
    var fat = []; fatSecs.forEach(function (s) { var o = so(s); if (o < 0) return; for (var k = 0; k < ss / 4; k++) fat.push(dv.getUint32(o + k * 4, true)); });
    function chain(start, tab) { var out = [], s = start, g = 0; while (s < 0xfffffffa && g++ < 400000) { out.push(s); s = tab[s]; if (s === undefined) break; } return out; }
    function readChain(start, size) { var cs = chain(start, fat), out = new Uint8Array(cs.length * ss), p = 0; cs.forEach(function (s) { var o = so(s); if (o >= 0) out.set(u8.subarray(o, o + ss), p); p += ss; }); return size != null ? out.subarray(0, Math.min(size, out.length)) : out; }
    var dirData = readChain(dirStart); if (!dirData.length) return r;
    var ents = [], ddv = new DataView(dirData.buffer, dirData.byteOffset, dirData.byteLength);
    for (i = 0; i + 128 <= dirData.length && ents.length < 5000; i += 128) {
      var nl = ddv.getUint16(i + 64, true), nm = ""; for (var k = 0; k < Math.max(0, nl / 2 - 1) && k < 31; k++) nm += String.fromCharCode(ddv.getUint16(i + k * 2, true));
      ents.push({ name: nm, type: dirData[i + 66], left: ddv.getUint32(i + 68, true), right: ddv.getUint32(i + 72, true), child: ddv.getUint32(i + 76, true), start: ddv.getUint32(i + 116, true), size: ddv.getUint32(i + 120, true) });
    }
    var root = ents[0]; if (!root) return r;
    var mini = null, miniFat = null;
    function loadMini() { if (mini) return; mini = readChain(root.start, root.size); var mf = readChain(miniStart, nMini * ss), md = new DataView(mf.buffer, mf.byteOffset, mf.byteLength); miniFat = []; for (var k = 0; k < mf.length / 4; k++) miniFat.push(md.getUint32(k * 4, true)); }
    function readEnt(e) {
      if (e.size < miniCut) { loadMini(); var cs = chain(e.start, miniFat), out = new Uint8Array(cs.length * mss), p = 0; cs.forEach(function (s) { var o = s * mss; if (o + mss <= mini.length) out.set(mini.subarray(o, o + mss), p); p += mss; }); return out.subarray(0, e.size); }
      return readChain(e.start, e.size);
    }
    var seen = {};
    (function walk(idx, path) { if (idx >= ents.length || seen[idx]) return; seen[idx] = 1; var e = ents[idx]; walk(e.left, path); var full = path + (path ? "/" : "") + e.name; e.path = full; r.entries.push(e); if (e.type === 1 && e.child < ents.length) walk(e.child, full); walk(e.right, path); })(root.child, "");
    r.ok = true; r.read = readEnt; return r;
  }
  function ovbaDecompress(b, start) {
    var out = [], p = start + 1; if (b[start] !== 1) return null;
    while (p + 2 <= b.length) {
      var hdr = b[p] | (b[p + 1] << 8), size = (hdr & 0x0fff) + 3, sig = (hdr >> 12) & 7, flag = hdr >> 15; if (sig !== 3) break;
      var end = Math.min(p + size, b.length), cs = out.length; p += 2;
      if (!flag) { for (var i = 0; i < 4096 && p < end; i++) out.push(b[p++]); }
      else {
        while (p < end) {
          var fl = b[p++];
          for (var bit = 0; bit < 8 && p < end; bit++) {
            if (!(fl & (1 << bit))) out.push(b[p++]);
            else {
              if (p + 1 >= end + 0 && p + 1 > b.length - 1) return null; var tok = b[p] | (b[p + 1] << 8); p += 2; var dec = out.length - cs; if (dec < 1) return null;
              var bc = 4; while ((1 << bc) < dec && bc < 12) bc++; var lm = 0xffff >> bc, len = (tok & lm) + 3, off = ((tok & ~lm & 0xffff) >> (16 - bc)) + 1;
              if (out.length - off < cs) return null; for (var q = 0; q < len; q++) out.push(out[out.length - off]);
            }
          }
        }
      }
      p = end; if (out.length > 4e6) break;
    }
    return out;
  }
  function vbaSources(cfb) {
    var mods = [];
    cfb.entries.forEach(function (e) {
      if (e.type !== 2 || !/(?:^|\/)VBA\//i.test(e.path)) return; var low = e.name.toLowerCase(); if (low === "dir" || low === "_vba_project" || e.name.charAt(0) < " ") return;
      var b = cfb.read(e), found = null;
      for (var i = 0; i < b.length - 3 && i < 20000 && !found; i++) {
        if (b[i] === 1 && ((b[i + 1] | (b[i + 2] << 8)) >> 12 & 7) === 3) { var o = ovbaDecompress(b, i); if (o && o.length > 8) { var t = String.fromCharCode.apply(null, o.slice(0, 9)); if (/^Attribut/.test(t)) found = String.fromCharCode.apply(null, o.length > 60000 ? o.slice(0, 60000) : o); } }
      }
      mods.push({ name: e.name, size: e.size, source: found });
    });
    return mods;
  }

  /* ---------- PDF ---------- */
  var PDF_KEYS = ["/JavaScript", "/JS", "/OpenAction", "/AA", "/Launch", "/EmbeddedFile", "/URI", "/SubmitForm", "/RichMedia", "/XFA", "/AcroForm", "/ObjStm", "/Encrypt", "/GoToR", "/GoToE", "/ImportData", "/Names", "/EmbeddedFiles"];
  function pdfScan(txt) {
    var cnt = {}; PDF_KEYS.forEach(function (k) { var re = new RegExp(k.replace("/", "\\/") + "(?![A-Za-z])", "g"), m = txt.match(re); if (m) cnt[k] = m.length; });
    var obf = (txt.match(/\/[A-Za-z]{0,20}#[0-9a-fA-F]{2}[A-Za-z#0-9]{0,20}/g) || []).filter(function (x) { return /#(?:4[1-9a-f]|5[0-9a]|6[1-9a-f]|7[0-9a])/i.test(x); });
    return { counts: cnt, obfuscatedNames: uniq(obf).slice(0, 10) };
  }

  /* ---------- rules engine ---------- */
  function compileRules(cfg) {
    if (cfg._compiled) return cfg._compiled; var out = [];
    (cfg.rules || []).forEach(function (r) {
      try { out.push({ r: r, re: new RegExp(r.re, (r.flags == null ? "i" : r.flags).replace(/[gy]/g, "") + "g"), not: r.not ? new RegExp(r.not, (r.flags == null ? "i" : r.flags).replace(/[gy]/g, "")) : null }); } catch (e) { out.push({ r: r, re: null, err: String(e) }); }
    });
    Object.defineProperty(cfg, "_compiled", { value: out, enumerable: false }); return out;
  }
  function lineIndex(text) { var idx = [0], p = -1; while ((p = text.indexOf("\n", p + 1)) !== -1) idx.push(p + 1); return idx; }
  function lineOf(idx, off) { var lo = 0, hi = idx.length - 1; while (lo < hi) { var mid = (lo + hi + 1) >> 1; if (idx[mid] <= off) lo = mid; else hi = mid - 1; } return lo + 1; }
  function snippet(text, off, len) { var s = Math.max(0, off - 20), e = Math.min(text.length, off + Math.min(len, 160) + 40); return text.slice(s, e).replace(/\s+/g, " ").trim(); }
  function detectLang(text, cfg, name) {
    var ext = ((name || "").split(".").pop() || "").toLowerCase(), hint = (cfg.ext_lang || {})[ext], hints = cfg.lang_hints || {}, scores = {};
    var sample = text.length > 200000 ? text.slice(0, 200000) : text;
    Object.keys(hints).forEach(function (l) { var s = 0; hints[l].forEach(function (rx) { try { var re = new RegExp(rx, "im"), m = sample.match(new RegExp(rx, "gim")); if (m) s += Math.min(m.length, 5); } catch (e) { } }); scores[l] = s; });
    if (/^#!.*\b(?:ba|z|da|k)?sh\b/.test(sample)) scores.bash = (scores.bash || 0) + 6;
    if (/^#!.*\bpython/.test(sample)) scores.python = (scores.python || 0) + 6;
    if (/^#!.*\b(?:node|deno)/.test(sample)) scores.javascript = (scores.javascript || 0) + 6;
    if (/^#!.*\bpwsh|powershell/i.test(sample)) scores.powershell = (scores.powershell || 0) + 6;
    if (/<\?php/i.test(sample)) scores.php = (scores.php || 0) + 8;
    if (/^\s*(?:Sub|Function)\s+\w+/im.test(sample) && /\bEnd\s+(?:Sub|Function)\b/i.test(sample)) { scores.vba = (scores.vba || 0) + 4; }
    var best = "unknown", bs = 0; Object.keys(scores).forEach(function (l) { if (scores[l] > bs) { bs = scores[l]; best = l; } });
    if (hint && (scores[hint] || 0) >= bs - 2) { best = hint; }
    else if (hint && bs < 3) best = hint;
    if (bs < 2 && !hint) best = "unknown";
    return { lang: best, scores: scores };
  }
  function ruleApplies(r, lang) { return !r.lang || r.lang.indexOf("any") > -1 || lang === "unknown" || r.lang.indexOf(lang) > -1; }
  /* true when a run of hex bytes is mostly counting upwards (a lookup table, not a payload) */
  function ascendingRun(s) { var b = (s.match(/[0-9a-f]{2}/gi) || []).map(function (x) { return parseInt(x, 16); }); if (b.length < 8) return false; var up = 0; for (var i = 1; i < b.length; i++) if (b[i] === b[i - 1] + 1) up++; return up / (b.length - 1) >= 0.6; }
  function scanRules(text, cfg, o) {
    o = o || {}; var comp = compileRules(cfg), idx = lineIndex(text), found = [], skip = {}; if (o.binary) (cfg.binary_skip || []).forEach(function (s) { skip[s] = 1; });
    var t0 = Date.now(), budget = o.budgetMs || 8000;
    for (var i = 0; i < comp.length; i++) {
      var c = comp[i]; if (!c.re) continue; var r = c.r; if (skip[r.id] || !ruleApplies(r, o.lang || "unknown")) continue;
      if (o.binary && SEV.indexOf(r.sev) < 2) continue;
      if (Date.now() - t0 > budget) { found.timedOut = true; break; }
      c.re.lastIndex = 0; var m, matches = [], n = 0, total = 0;
      while ((m = c.re.exec(text)) && n < 400) {
        if ((c.not && c.not.test(m[0])) || (r.reject === "ascending" && ascendingRun(m[0]))) { n++; if (m[0].length === 0) c.re.lastIndex++; continue; }
        total++; if (matches.length < 25) matches.push({ line: lineOf(idx, m.index), text: snippet(text, m.index, m[0].length), layer: o.layer || "L0", start: m.index, len: m[0].length });
        n++; if (m[0].length === 0) c.re.lastIndex++;
      }
      if (total) found.push({ id: r.id, title: r.title, cat: r.cat, sev: r.sev, attack: r.attack, why: r.why, count: total, matches: matches, rule: true });
    }
    return found;
  }

  /* ---------- decoding layers ---------- */
  function b64bytes(s) {
    s = s.replace(/[^A-Za-z0-9+\/]/g, ""); if (s.length < 8) return null; var T = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", out = [], buf = 0, bits = 0;
    for (var i = 0; i < s.length; i++) { buf = (buf << 6) | T.indexOf(s[i]); bits += 6; if (bits >= 8) { bits -= 8; out.push((buf >> bits) & 255); buf &= (1 << bits) - 1; } }
    return new Uint8Array(out);
  }
  function printableRatio(s) { if (!s.length) return 0; var ok = 0; for (var i = 0; i < s.length; i++) { var c = s.charCodeAt(i); if (c === 9 || c === 10 || c === 13 || (c >= 32 && c < 127)) ok++; } return ok / s.length; }
  function bytesToText(b, minPrint) {
    if (!b || b.length < 6) return null; var z = 0, i; for (i = 1; i < Math.min(b.length, 200); i += 2) if (b[i] === 0) z++;
    var t; if (z > Math.min(b.length, 200) / 2 * 0.8) { var ch = []; for (i = 0; i + 1 < b.length && ch.length < 400000; i += 2) ch.push(b[i] | (b[i + 1] << 8)); t = String.fromCharCode.apply(null, ch.slice(0, 200000)); }
    else t = latin1(b.subarray(0, 400000));
    return printableRatio(t) >= minPrint ? t : null;
  }
  function findDecodables(text, cfg) {
    var dc = cfg.decode || {}, minP = dc.min_printable || 0.85, out = [], m, re, seenB = {};
    var work = text.length > 600000 ? text.slice(0, 600000) : text;
    re = /(?:^|[\s"'`(;|&])-(?:e|ec|en|enc|enco|encod|encode|encoded|encodedc\w*)\s+["']?([A-Za-z0-9+\/]{16,}={0,2})/gi;
    while ((m = re.exec(work)) && out.length < 40) { var d = bytesToText(b64bytes(m[1]), 0.8); if (d) { seenB[m[1]] = 1; out.push({ kind: "PowerShell -EncodedCommand (Base64, UTF-16LE)", text: d }); } }
    re = new RegExp("[A-Za-z0-9+\\/]{" + (dc.min_b64 || 24) + ",}={0,2}", "g");
    while ((m = re.exec(work)) && out.length < 60) { if (seenB[m[0]]) continue; if (/^[A-Fa-f0-9]+$/.test(m[0]) || /^[A-Za-z]+$/.test(m[0]) && !/[A-Z]/.test(m[0].slice(1)) ) continue; var dd = bytesToText(b64bytes(m[0]), minP); if (dd && dd.length >= 8) out.push({ kind: "Base64", text: dd }); }
    re = /\b(?:[0-9a-f]{2}){12,}\b/gi;
    while ((m = re.exec(work)) && out.length < 70) { if (m[0].length % 2) continue; var hb = new Uint8Array(m[0].length / 2); for (var i = 0; i < hb.length; i++) hb[i] = parseInt(m[0].substr(i * 2, 2), 16); var ht = bytesToText(hb, minP); if (ht) out.push({ kind: "Hex string", text: ht }); }
    re = /(?:\\x[0-9a-f]{2}){8,}|(?:0x[0-9a-f]{2}\s*,\s*){7,}0x[0-9a-f]{2}/gi;
    while ((m = re.exec(work)) && out.length < 80) { var hh = m[0].match(/[0-9a-f]{2}/gi).map(function (x) { return parseInt(x, 16); }); if (/^\\x/i.test(m[0])) hh = m[0].match(/\\x([0-9a-f]{2})/gi).map(function (x) { return parseInt(x.slice(2), 16); }); var ht2 = bytesToText(new Uint8Array(hh), minP); if (ht2) out.push({ kind: "Hex escapes", text: ht2 }); }
    if (/(?:%[0-9a-f]{2}){3,}/i.test(work)) {
      var dec = work.replace(/(?:%[0-9a-f]{2})+/gi, function (s) { try { return decodeURIComponent(s); } catch (e) { var o = ""; s.replace(/%([0-9a-f]{2})/gi, function (_, h) { o += String.fromCharCode(parseInt(h, 16)); }); return o; } });
      if (dec !== work) out.push({ kind: "URL encoding", text: dec });
    }
    var cc = [];
    re = /String\.fromCharCode\s*\(([^)]{10,2000})\)/gi; while ((m = re.exec(work)) && cc.length < 20) cc.push(m[1].match(/0x[0-9a-f]+|\d+/gi));
    re = /(?:\bchrw?\$?\s*\(\s*(\d+)\s*\)\s*[&+]\s*){3,}\bchrw?\$?\s*\(\s*\d+\s*\)/gi; while ((m = re.exec(work)) && cc.length < 20) cc.push(m[0].match(/\(\s*(\d+)\s*\)/g).map(function (x) { return x.replace(/[^\d]/g, ""); }));
    re = /(?:\[char\]\s*(?:0x[0-9a-f]+|\d+)\s*(?:\+|,)\s*){3,}\[char\]\s*(?:0x[0-9a-f]+|\d+)/gi; while ((m = re.exec(work)) && cc.length < 20) cc.push(m[0].match(/0x[0-9a-f]+|\d+/gi));
    cc.forEach(function (codes) { if (!codes) return; var s = codes.map(function (c) { return String.fromCharCode(/^0x/i.test(c) ? parseInt(c, 16) : parseInt(c, 10)); }).join(""); if (s.length >= 4 && printableRatio(s) > 0.9) out.push({ kind: "Character codes", text: s }); });
    var cat = (work.match(/["']\s*[+&]\s*["']/g) || []).length;
    if (cat >= 5) out.push({ kind: "String concatenation joined", text: work.replace(/["']\s*[+&]\s*["']/g, "") });
    var bt = (work.match(/[A-Za-z]`[A-Za-z]/g) || []).length;
    if (bt >= 3) out.push({ kind: "PowerShell backticks removed", text: work.replace(/`(?=[A-Za-z0-9])/g, "") });
    var kws = dc.reverse_keywords || [], lines = work.split(/\r?\n/), revOut = [], hit = false;
    lines.forEach(function (ln) {
      if (ln.length >= 20 && ln.length < 5000) { var rv = ln.split("").reverse().join(""), lo = ln.toLowerCase(), rl = rv.toLowerCase(), gain = kws.some(function (k) { return rl.indexOf(k) > -1 && lo.indexOf(k) === -1; }); if (gain) { revOut.push(rv); hit = true; } }
    });
    if (hit) out.push({ kind: "Reversed text", text: revOut.join("\n") });
    return out;
  }
  function decodeLayers(text, cfg) {
    var dc = cfg.decode || {}, maxD = dc.max_depth || 3, maxL = dc.max_layers || 24, layers = [], seen = {}, queue = [{ id: "L0", text: text, depth: 0, path: [] }];
    seen[text.length + ":" + text.slice(0, 200)] = 1;
    while (queue.length && layers.length < maxL) {
      var cur = queue.shift(); if (cur.depth >= maxD) continue;
      var cands = findDecodables(cur.text, cfg);
      for (var i = 0; i < cands.length && layers.length < maxL; i++) {
        var c = cands[i], key = c.text.length + ":" + c.text.slice(0, 200) + c.text.slice(-60); if (seen[key] || c.text.length < 6) continue; seen[key] = 1;
        var t = c.text.length > 500000 ? c.text.slice(0, 500000) : c.text, id = "L" + (layers.length + 1), path = cur.path.concat([c.kind]);
        var layer = { id: id, parent: cur.id, depth: cur.depth + 1, kind: c.kind, path: path, text: t, length: c.text.length };
        layers.push(layer); queue.push({ id: id, text: t, depth: cur.depth + 1, path: path });
      }
    }
    return layers;
  }

  /* ---------- verdict ---------- */
  function scoreFindings(findings, cfg) {
    var w = cfg.severity_weights || { info: 0, low: 5, medium: 15, high: 30, critical: 50 }, score = 0, max = "info", seen = {};
    var parts = []; findings.forEach(function (f) { if (seen[f.id]) return; seen[f.id] = 1; score += w[f.sev] || 0; parts.push({ id: f.id, title: f.title, sev: f.sev, weight: w[f.sev] || 0 }); if (SEV.indexOf(f.sev) > SEV.indexOf(max)) max = f.sev; });
    var raw = score; score = Math.min(100, score); var steps = cfg.verdict || [], v = steps[0];
    var real = findings.filter(function (f) { return f.sev !== "info"; }).length;
    if (real === 0) v = steps[0]; else { steps.forEach(function (s) { if (s.min > 0 && score >= s.min) v = s; }); if (v === steps[0]) v = steps[1]; }
    var force = cfg.verdict_force || {}, order = ["none", "low", "suspicious", "high"];
    var forced = null, byScore = v.id;
    if (force[max] && order.indexOf(force[max]) > order.indexOf(v.id)) { v = steps.filter(function (s) { return s.id === force[max]; })[0] || v; forced = { severity: max, level: v.id, scoreLevel: byScore }; }
    return { score: score, level: v.id, label: v.label, note: v.note, maxSeverity: max, parts: parts, raw: raw, forced: forced, bands: steps.map(function (s) { return { id: s.id, min: s.min }; }) };
  }
  function sortFindings(f) { f.sort(function (a, b) { return SEV.indexOf(b.sev) - SEV.indexOf(a.sev) || b.count - a.count; }); return f; }

  /* ---------- script / text analysis ---------- */
  var MAX_TEXT = 3000000;
  function analyzeText(text, opts) {
    opts = opts || {}; var cfg = opts.cfg, truncated = false;
    if (text.length > MAX_TEXT) { text = text.slice(0, MAX_TEXT); truncated = true; }
    var res = { kind: "script", name: opts.name || "", chars: text.length, truncated: truncated }; var dl = detectLang(text, cfg, opts.name);
    res.lang = opts.lang && opts.lang !== "auto" ? opts.lang : dl.lang; res.langScores = dl.scores; res.langDetected = dl.lang;
    var lines = text.split(/\r?\n/); res.lines = lines.length;
    var findings = scanRules(text, cfg, { lang: res.lang, layer: "L0", binary: !!opts.binary });
    var lineMax = 0; lines.forEach(function (l) { if (l.length > lineMax) lineMax = l.length; }); res.longestLine = lineMax;
    var ll = cfg.long_line || {};
    if (lineMax >= (ll.min_chars || 3000) && (lines.filter(function (l) { return l.trim(); }).length <= 6 || lineMax / Math.max(1, text.length) > (ll.min_lines_ratio || 0.5)) && !opts.binary) {
      findings.push({ id: "long_one_liner", title: ll.title || "Very long one-line script", cat: "obfuscation", sev: ll.sev || "medium", attack: ll.attack || "T1027", why: ll.why || "", count: 1, matches: [{ line: lines.findIndex(function (l) { return l.length === lineMax; }) + 1, text: "line of " + lineMax.toLocaleString() + " characters", layer: "L0" }] });
    }
    res.layers = [];
    if (!opts.noDecode) {
      var layers = decodeLayers(text, cfg), byId = { L0: { path: [] } }, hidden = [];
      layers.forEach(function (L) {
        var lf = scanRules(L.text, cfg, { lang: /^(?:String concatenation|Reversed|PowerShell backticks)/.test(L.kind) ? res.lang : "unknown", layer: L.id, binary: !!opts.binary }); L.findings = lf.length; L.matched = lf.map(function (f) { return f.id; });
        L.iocs = extractIOCs(L.text, cfg); lf.forEach(function (f) {
          f.matches.forEach(function (m) { m.via = L.path.join(" → "); });
          var ex = findings.filter(function (g) { return g.id === f.id; })[0];
          if (ex) { ex.count += f.count; f.matches.forEach(function (m) { if (ex.matches.length < 40) ex.matches.push(m); }); } else findings.push(f);
        });
        if (lf.some(function (f) { return SEV.indexOf(f.sev) >= 2; })) hidden.push(L);
        res.layers.push({ id: L.id, parent: L.parent, depth: L.depth, kind: L.kind, path: L.path, length: L.length, findings: L.findings, matched: L.matched, text: L.text.slice(0, 20000), more: L.text.length > 20000 });
      });
      if (hidden.length) {
        var dfc = cfg.decoded_finding || {}; findings.push({ id: dfc.id || "decoded_hidden", title: dfc.title || "Hidden content revealed by decoding", cat: dfc.cat || "encoded", sev: dfc.sev || "high", attack: dfc.attack || "T1140", why: dfc.why || "", count: hidden.length, matches: hidden.slice(0, 5).map(function (L) { return { line: 0, text: "layer " + L.id + " (" + L.path.join(" → ") + ") matched " + L.matched.join(", "), layer: L.id }; }) });
      }
      res.decodedIocs = layers.reduce(function (a, L) { return mergeIocs(a, L.iocs); }, { urls: [], ips: [], domains: [], emails: [], cves: [], hashes: [] });
    }
    (function () { /* minified or bundled libraries are long on purpose: relax only when nothing else is suspicious */
      var lo = findings.filter(function (f) { return f.id === "long_one_liner"; })[0]; if (!lo) return;
      var other = findings.some(function (f) { return f.id !== "long_one_liner" && SEV.indexOf(f.sev) >= 2; });
      var min = /\.(?:min|bundle|packed)\.(?:js|css)$|\.min$/i.test(opts.name || "") || /^\s*\/[*!]/.test(text) || /sourceMappingURL=/.test(text.slice(-400)) || /^\s*!function\(|^\s*\(function\(|^\s*"use strict";/.test(text.slice(0, 200));
      if (min && !other) { lo.sev = "info"; lo.title = "Very long line (looks like a minified or bundled library)"; lo.why = "The name or the first characters match a minified or bundled script, and no other rule fired. Minified code is hard to read but normal. A real obfuscated script would normally trip other rules."; lo.minified = true; }
    })();
    res.findings = sortFindings(findings); res.iocs = extractIOCs(text, cfg);
    if (res.decodedIocs) res.iocs = mergeIocs(res.iocs, res.decodedIocs);
    res.hashes = { md5: md5(new TextEncoder().encode(text)) }; res.text = text;
    EXT.text.forEach(function (fn) { try { fn(text, res, cfg, opts); } catch (err) { (res.notes = res.notes || []).push("One extra check failed and was skipped (" + err.message + ")."); } });
    res.findings = sortFindings(res.findings);
    res.verdict = scoreFindings(res.findings, cfg);
    return res;
  }

  /* ---------- file analysis ---------- */
  function F(id, title, cat, sev, attack, why, ev, count) { return { id: id, title: title, cat: cat, sev: sev, attack: attack, why: why, count: count || 1, matches: (ev || []).map(function (t) { return { line: 0, text: t, layer: "L0" }; }), rule: false }; }
  var PE_HINTS = {
    pe_packer_section: function (h) { return F("pe_packer_section", "Packer section name: " + h.packer, "packing", "medium", "T1027.002", "The section name belongs to the " + h.packer + " packer or protector. Packed programs hide their real code from static analysis. Packers are also used by honest software.", [h.section]); },
    pe_high_entropy_section: function (h) { return F("pe_high_entropy_section", "High-entropy section (" + h.section + ")", "packing", "medium", "T1027.002", "Data that looks random (entropy " + h.entropy + " of 8) usually means compressed or encrypted code. This hides the real behaviour.", [h.section + " entropy " + h.entropy]); },
    pe_rwx_section: function (h) { return F("pe_rwx_section", "Section is writable and executable", "packing", "medium", "T1027.002", "Code that can rewrite itself is typical of packers and self-modifying malware.", [h.section]); },
    pe_virtual_only_exec: function (h) { return F("pe_virtual_only_exec", "Executable section with no file data", "packing", "medium", "T1027.002", "An executable section that is empty on disk but large in memory is where an unpacker writes the real code (UPX does this).", [h.section + " virtual size " + h.vsize]); },
    pe_odd_section_name: function (h) { return F("pe_odd_section_name", "Unprintable section name", "packing", "low", "T1027", "Section names with odd characters appear in packed or tampered files.", [h.section]); },
    pe_section_outside: function (h) { return F("pe_section_outside", "Section extends beyond the file", "anomaly", "low", "T1027", "The header describes data that is not in the file: truncated, damaged or deliberately malformed.", [h.section]); },
    pe_few_imports: function (h) { return F("pe_few_imports", "Very few imports", "packing", "low", "T1027.002", "Only " + h.count + " imported functions. Packed programs resolve most functions at run time and import little.", []); },
    pe_entry_last_section: function (h) { return F("pe_entry_last_section", "Entry point in the last section", "packing", "medium", "T1027.002", "Normal compilers start code in the first code section. Starting in the last one suggests a packer stub or appended code.", [h.section]); },
    pe_entry_outside: function (h) { return F("pe_entry_outside", "Entry point outside every section", "anomaly", "medium", "T1027", "Execution would start in memory that is not backed by a section: unusual and often malicious or damaged.", ["RVA 0x" + h.rva.toString(16)]); },
    pe_overlay_entropy: function (h) { return F("pe_overlay_entropy", "Large high-entropy data appended to the file", "packing", "low", "T1027.009", "Compressed or encrypted data after the last section (" + h.size.toLocaleString() + " bytes) is how droppers carry a payload. Installers do the same.", ["entropy " + h.entropy]); },
    pe_timestamp_zero: function () { return F("pe_timestamp_zero", "Compile timestamp is zero", "anomaly", "info", "T1070.006", "Some build tools zero the date for reproducible builds. Malware authors sometimes do it too.", []); },
    pe_timestamp_future: function (h) { return F("pe_timestamp_future", "Compile timestamp is in the future", "anomaly", "low", "T1070.006", "A date after today means the header was altered.", [h.date]); },
    pe_timestamp_old: function (h) { return F("pe_timestamp_old", "Compile timestamp before 1992", "anomaly", "low", "T1070.006", "The Windows NT era began in 1993, so an earlier date means the header was altered.", [h.date]); }
  };
  function importFindings(imports, cfg) {
    var have = {}; imports.forEach(function (d) { d.funcs.forEach(function (f) { var l = f.toLowerCase(); have[l] = f; if (/[aw]$/.test(l)) have[l.slice(0, -1)] = f; if (/ex[aw]$/.test(l)) have[l.slice(0, -3)] = f; if (/ex$/.test(l)) have[l.slice(0, -2)] = f; }); });
    var out = [];
    (cfg.import_groups || []).forEach(function (g) {
      if (g.sets) { var hits = [], okSets = 0; g.sets.forEach(function (set) { var h = set.filter(function (a) { return have[a.toLowerCase()]; }); if (h.length) { okSets++; hits = hits.concat(h); } }); if (okSets >= (g.min_sets || g.sets.length)) out.push(F(g.id, g.title, "imports", g.sev, g.attack, g.why, hits)); }
      else { var h2 = (g.apis || []).filter(function (a) { return have[a.toLowerCase()]; }); if (h2.length >= (g.min || 2)) out.push(F(g.id, g.title, "imports", g.sev, g.attack, g.why, h2)); }
    });
    return out;
  }
  function dangerousExt(name, cfg) {
    var base = name.split("/").pop(), parts = base.toLowerCase().split("."), ext = parts.length > 1 ? parts.pop() : "", de = cfg.dangerous_ext || {};
    return { ext: ext, desc: de[ext] || "", dangerous: !!de[ext], doubleExt: parts.length > 1 && /^(?:pdf|docx?|xlsx?|pptx?|txt|jpe?g|png|gif|rtf|csv|zip|mp[34])$/.test(parts[parts.length - 1]) && !!de[ext] };
  }
  function zipFindings(z, cfg, kind) {
    var out = [], dang = [], dbl = [], trav = [], enc = 0, bomb = false, totalU = 0, totalC = 0;
    z.entries.forEach(function (e) {
      if (/\/$/.test(e.name)) return; var d = dangerousExt(e.name, cfg); totalU += e.usize; totalC += e.csize;
      if (d.dangerous) dang.push(e.name + " (" + d.desc + ")"); if (d.doubleExt) dbl.push(e.name); if (/(?:^|\/)\.\.(?:\/|$)|^\/|^[a-z]:[\\/]/i.test(e.name)) trav.push(e.name); if (e.encrypted) enc++;
      if (e.usize > 200e6 && e.csize > 0 && e.usize / e.csize > 1000) bomb = true;
    });
    if (kind === "archive") { if (dang.length) out.push(F("zip_dangerous_ext", "Archive holds executable or script files", "archive", dang.some(function (x) { return /(?:exe|scr|js|vbs|hta|lnk|bat|cmd|ps1|iso|dll|msi|jse|vbe|wsf)\b/i.test(x); }) ? "medium" : "low", "T1204.002", "These file types run code when opened. Malware is often delivered inside archives so that mail scanners do not see it.", dang.slice(0, 15), dang.length)); }
    if (dbl.length) out.push(F("zip_double_ext", "Double extension (document name hiding a program)", "archive", "high", "T1036.007", "Names like invoice.pdf.exe rely on Windows hiding the real extension.", dbl.slice(0, 10), dbl.length));
    if (trav.length) out.push(F("zip_traversal", "Path traversal in archive entry names", "archive", "medium", "T1036", "Names such as ../ can write files outside the extraction folder (Zip Slip).", trav.slice(0, 10), trav.length));
    if (enc) out.push(F("zip_encrypted", "Password-protected entries", "archive", "low", "T1027.013", "Encrypted content cannot be inspected by scanners, which is why attackers use passwords in phishing. Argos did not look inside.", [enc + " encrypted entr" + (enc === 1 ? "y" : "ies")], enc));
    if (bomb) out.push(F("zip_bomb", "Extreme compression ratio", "archive", "medium", "T1499", "A tiny file that expands to hundreds of megabytes can crash scanners and systems (zip bomb).", []));
    return out;
  }

  function analyzeBytes(input, opts) {
    opts = opts || {}; var cfg = opts.cfg, u8 = toU8(input), name = opts.name || "";
    var res = { kind: "file", name: name, size: u8.length, findings: [], details: {}, iocs: { urls: [], ips: [], domains: [], emails: [], cves: [], hashes: [] }, notes: [] };
    res.type = detectType(u8, name); res.entropy = { overall: entropy(u8), map: entropyMap(u8) };
    var hp = hashAll(u8);
    return hp.then(function (h) {
      res.hashes = h; var fam = res.type.family, fnd = res.findings, pending = Promise.resolve();
      var packedOk = ["pe", "elf", "macho", "unknown", "other"].indexOf(fam) > -1;
      if (packedOk && res.entropy.overall >= ((cfg.entropy || {}).file_packed || 7.0) && u8.length >= 8192) fnd.push(F("file_high_entropy", "Overall entropy is very high (" + res.entropy.overall + " of 8)", "packing", fam === "unknown" ? "low" : "medium", "T1027.002", "Random-looking data means the file is compressed, encrypted or packed. Static analysis cannot see inside it.", ["overall entropy " + res.entropy.overall]));
      var strs = null, joined = "";
      function stringsText() { if (strs) return joined; strs = extractStrings(u8, 5); var parts = [], tot = 0; for (var i = 0; i < strs.length && tot < 16e6; i++) { parts.push(strs[i].s); tot += strs[i].s.length + 1; } joined = parts.join("\n"); res.stringCount = strs.length; res.strings = strs.slice(0, 3000).map(function (s) { return { s: s.s.slice(0, 300), o: s.o, e: s.e }; }); return joined; }
      if (fam === "text") {
        var tx; if (startsWith(u8, [0xff, 0xfe])) tx = new TextDecoder("utf-16le").decode(u8.subarray(2)); else if (startsWith(u8, [0xfe, 0xff])) tx = new TextDecoder("utf-16be").decode(u8.subarray(2)); else tx = utf8(u8);
        var sr = analyzeText(tx, { cfg: cfg, name: name, lang: opts.lang }); res.script = sr; res.findings = fnd = fnd.concat(sr.findings); res.iocs = mergeIocs(res.iocs, sr.iocs); res.notes.push("Text file: analysed as a " + sr.lang + " script."); res.verdict = sr.verdict; return runExt("text", u8, res, cfg, opts).then(function () { res.findings = sortFindings(res.findings); res.verdict = scoreFindings(res.findings, cfg); return res; });
      }
      var text = stringsText();
      if (fam === "pe") {
        var pe = parsePE(u8, cfg); res.details.pe = pe;
        if (pe.ok) { pe.hints.forEach(function (h) { var f = PE_HINTS[h.id] && PE_HINTS[h.id](h); if (f) fnd.push(f); }); fnd = fnd.concat(importFindings(pe.imports, cfg)); res.findings = fnd; if (pe.signature) res.notes.push("Authenticode signature present (size " + pe.signatureSize.toLocaleString() + " bytes). Argos did not validate the certificate chain; a signature does not prove the file is safe."); else res.notes.push("No digital signature."); }
        else res.notes = res.notes.concat(pe.notes);
      } else if (fam === "elf") {
        var el = parseELF(u8); res.details.elf = el;
        if (el.ok) {
          if (/UPX!/.test(latin1(u8, 0, Math.min(u8.length, 1 << 20)))) fnd.push(F("elf_upx", "UPX packer signature", "packing", "medium", "T1027.002", "The UPX marker is present, so the real code is compressed.", ["UPX!"]));
          el.sections.forEach(function (s) { if (s.entropy >= 7.2 && s.size >= 2048) fnd.push(F("elf_high_entropy_section", "High-entropy section " + s.name, "packing", "medium", "T1027.002", "Random-looking data in a section suggests packing or encryption.", [s.name + " entropy " + s.entropy])); });
          el.hints.forEach(function (h) { if (h.id === "elf_no_sections") fnd.push(F("elf_no_sections", "No section header table", "packing", "low", "T1027.002", "Stripped section headers are typical of packed or hand-crafted ELF files.", [])); });
        }
      } else if (fam === "macho") {
        var mo = parseMachO(u8); res.details.macho = mo; if (mo.ok && !mo.codeSignature && !mo.fat) res.notes.push("No code signature load command (macOS will block most unsigned downloads).");
        if (mo.ok) mo.segments.forEach(function (s) { if (s.entropy >= 7.4 && s.fileSize >= 4096 && s.name !== "__TEXT_ENCRYPTED") fnd.push(F("macho_high_entropy", "High-entropy segment " + s.name, "packing", "low", "T1027.002", "Random-looking data suggests packing or encryption.", [s.name + " entropy " + s.entropy])); });
      } else if (fam === "pdf") {
        var ptxt = latin1(u8, 0, Math.min(u8.length, 60e6)), ps = pdfScan(ptxt); res.details.pdf = ps;
        pending = pdfStreams(u8, ptxt, cfg).then(function (ex) { if (ex.length) { res.details.pdf.decodedStreams = ex.length; var jt = ex.join("\n"); var ps2 = pdfScan(jt); Object.keys(ps2.counts).forEach(function (k) { ps.counts[k] = (ps.counts[k] || 0) + ps2.counts[k]; }); var sf = scanRules(jt, cfg, { lang: "javascript", layer: "L0" }); sf.forEach(function (f) { f.matches.forEach(function (m) { m.via = "PDF stream"; }); }); res.findings = res.findings.concat(sf); res.iocs = mergeIocs(res.iocs, extractIOCs(jt, cfg)); } pdfFindings(ps, res.findings); });
      } else if (fam === "rtf") {
        var rt = latin1(u8, 0, Math.min(u8.length, 50e6)), rc = {}; ["\\objdata", "\\objemb", "\\objautlink", "\\objupdate", "\\ddeauto", "\\dde"].forEach(function (k) { var c = rt.split(k).length - 1; if (c) rc[k] = c; }); res.details.rtf = rc;
        if (rc["\\objdata"] || rc["\\objemb"]) fnd.push(F("rtf_embedded_object", "RTF with embedded OLE object", "document", "high", "T1203", "Embedded objects in RTF are how Equation Editor exploits (such as CVE-2017-11882) and dropped payloads are delivered.", Object.keys(rc))); if (/equation\.3/i.test(rt)) fnd.push(F("rtf_equation", "Equation Editor object referenced", "document", "high", "T1203", "Equation.3 objects are tied to old memory-corruption exploits.", ["Equation.3"]));
        if (rc["\\ddeauto"]) fnd.push(F("rtf_dde", "DDE auto-execute in RTF", "document", "high", "T1559.002", "Dynamic Data Exchange can start a command when the document opens.", ["\\ddeauto"]));
      } else if (fam === "lnk") {
        res.notes.push("Windows shortcut: the command it launches is checked through the strings below.");
        fnd.push(F("lnk_shortcut", "Windows shortcut file", "document", "low", "T1204.002", "Shortcut files can run commands with arguments and are a common phishing payload. Review the strings for the command line.", []));
      } else if (fam === "ole") {
        pending = oleAnalysis(u8, res, cfg);
      } else if (fam === "zip") {
        pending = zipAnalysis(u8, res, cfg);
      } else if (fam === "archive") {
        res.notes.push("Archive format not unpacked by Argos (" + res.type.desc + "). Hash it and test the contents separately.");
      }
      pending = pending.then(function () { return runExt(fam, u8, res, cfg, opts); });
      return pending.then(function () {
        var sf = scanRules(text, cfg, { lang: "unknown", layer: "L0", binary: true }); res.findings = res.findings.concat(sf);
        var sIocs = extractIOCs(text, cfg); res.iocs = mergeIocs(res.iocs, sIocs);
        /* decode inside the strings once */
        if (["pe", "elf", "macho", "lnk", "ole", "rtf", "unknown", "other"].indexOf(fam) > -1 && text.length < 4e6) {
          var lay = decodeLayers(text, cfg).slice(0, 12), hid = [];
          lay.forEach(function (L) { var lf = scanRules(L.text, cfg, { lang: "unknown", layer: L.id, binary: true }); lf = lf.filter(function (f) { return SEV.indexOf(f.sev) >= 2; }); if (lf.length) { hid.push(L); lf.forEach(function (f) { f.matches.forEach(function (m) { m.via = L.path.join(" → "); }); res.findings.push(f); }); res.iocs = mergeIocs(res.iocs, extractIOCs(L.text, cfg)); } });
          if (hid.length) res.findings.push(F("decoded_hidden", "Hidden content revealed by decoding", "encoded", "high", "T1140", "Decoding an embedded string produced text that matches malicious patterns.", hid.slice(0, 4).map(function (L) { return L.path.join(" → "); })));
        }
        var seen = {}, merged = []; res.findings.forEach(function (f) { var k = f.id + (f.rule ? "" : "|" + (f.matches[0] || {}).text); if (seen[k]) return; seen[k] = 1; merged.push(f); }); res.findings = sortFindings(merged);
        res.verdict = scoreFindings(res.findings, cfg); return res;
      });
    });
  }
  function pdfFindings(ps, fnd) {
    var c = ps.counts, js = (c["/JavaScript"] || 0) + (c["/JS"] || 0);
    if (js) fnd.push(F("pdf_javascript", "PDF contains JavaScript", "document", "high", "T1059.007", "Embedded JavaScript is the most common way malicious PDFs attack readers. Honest PDFs rarely need it (some forms do).", ["/JavaScript or /JS x" + js], js));
    if (c["/OpenAction"] || c["/AA"]) fnd.push(F("pdf_auto_action", "Action runs when the PDF opens", "document", js ? "high" : "medium", "T1204.002", "OpenAction or additional actions fire without the reader clicking. Combined with JavaScript or Launch it runs code on open.", ["/OpenAction x" + (c["/OpenAction"] || 0) + ", /AA x" + (c["/AA"] || 0)]));
    if (c["/Launch"]) fnd.push(F("pdf_launch", "PDF launch action", "document", "high", "T1204.002", "A /Launch action asks the reader to start a program or open a file outside the PDF.", ["/Launch x" + c["/Launch"]]));
    if (c["/EmbeddedFile"]) fnd.push(F("pdf_embedded_file", "PDF has an embedded file", "document", "medium", "T1204.002", "Files hidden inside a PDF are used to carry executables, scripts or other documents.", ["/EmbeddedFile x" + c["/EmbeddedFile"]]));
    if (c["/RichMedia"] || c["/XFA"]) fnd.push(F("pdf_rich_content", "PDF rich media or XFA forms", "document", "low", "T1203", "Flash and XFA have a long history of reader exploits.", Object.keys(c).filter(function (k) { return k === "/RichMedia" || k === "/XFA"; })));
    if (c["/SubmitForm"] || c["/ImportData"] || c["/GoToR"] || c["/GoToE"]) fnd.push(F("pdf_external_action", "PDF form submit or remote jump", "document", "low", "T1566.001", "Can send form data out or open another file.", Object.keys(c).filter(function (k) { return ["/SubmitForm", "/ImportData", "/GoToR", "/GoToE"].indexOf(k) > -1; })));
    if (ps.obfuscatedNames.length) fnd.push(F("pdf_name_obfuscation", "Obfuscated PDF names (#xx escapes)", "document", "medium", "T1027", "Writing keywords as /J#61vaScript hides them from simple scanners.", ps.obfuscatedNames));
  }
  function pdfStreams(u8, txt, cfg) {
    var re = /stream\r?\n/g, m, jobs = [], k = 0;
    while ((m = re.exec(txt)) && k < 60) {
      var s = m.index + m[0].length, e = txt.indexOf("endstream", s); if (e < 0) break; var dict = txt.slice(Math.max(0, m.index - 400), m.index); var dstart = dict.lastIndexOf("obj"); dict = dict.slice(dstart < 0 ? 0 : dstart);
      if (/FlateDecode|\/Fl\b/.test(dict) && e - s > 16 && e - s < 4e6) { jobs.push(inflate(u8.subarray(s, e), "deflate", 2e6)); k++; }
      re.lastIndex = e;
    }
    return Promise.all(jobs).then(function (r) { return r.filter(function (b) { return b && b.length > 20; }).map(function (b) { return latin1(b, 0, Math.min(b.length, 2e6)); }).filter(function (t) { return printableRatio(t.slice(0, 2000)) > 0.85; }); });
  }
  function oleAnalysis(u8, res, cfg) {
    var cfb = parseCFB(u8), fnd = res.findings; res.details.ole = { streams: [] };
    if (!cfb.ok) { res.notes.push("OLE structure could not be parsed (damaged or unusual file)."); return Promise.resolve(); }
    var names = cfb.entries.map(function (e) { return e.path; }); res.details.ole.streams = cfb.entries.filter(function (e) { return e.type === 2; }).map(function (e) { return { path: e.path, size: e.size }; }).slice(0, 200);
    var has = function (rx) { return names.some(function (n) { return rx.test(n); }); };
    res.details.ole.app = has(/^WordDocument$/) ? "Word" : has(/^(?:Workbook|Book)$/) ? "Excel" : has(/^PowerPoint Document$/) ? "PowerPoint" : has(/^__properties_version1\.0$/) ? "Outlook message" : has(/\x05SummaryInformation|Installer|\x04/) ? "MSI or other" : "";
    return officeMacros(cfb, null, res, cfg, has);
  }
  function officeMacros(cfb, ooxml, res, cfg, has) {
    var fnd = res.findings;
    has = has || function (rx) { return cfb.entries.some(function (e) { return rx.test(e.path); }); };
    var vba = has(/(?:^|\/)VBA\//i) || has(/_VBA_PROJECT/i) || has(/(?:^|\/)Macros\//i);
    if (vba) {
      var mods = vbaSources(cfb); res.details.macros = { present: true, modules: mods.map(function (m) { return { name: m.name, size: m.size, readable: !!m.source }; }) };
      fnd.push(F("office_macros", "Document contains VBA macros", "document", "medium", "T1059.005", "Macros are the most common way malicious Office files run code. Legitimate documents use them too.", mods.map(function (m) { return m.name + (m.source ? " (readable)" : " (source not readable)"); })));
      var all = mods.filter(function (m) { return m.source; }).map(function (m) { return "' ===== module " + m.name + " =====\n" + m.source; }).join("\n");
      if (all) { res.details.macros.source = all.slice(0, 200000); var sr = analyzeText(all, { cfg: cfg, lang: "vba", name: "macro.vba" }); sr.findings.forEach(function (f) { f.matches.forEach(function (m) { m.via = "VBA macro"; }); }); res.findings = res.findings.concat(sr.findings); res.iocs = mergeIocs(res.iocs, sr.iocs); res.details.macros.lang = "vba"; }
      else res.notes.push("Macro project present but its source could not be extracted (it may be purged or stomped: the compiled code can differ from the visible text).");
    }
    if (has(/Ole10Native|ObjectPool/i)) fnd.push(F("office_embedded_ole", "Embedded OLE object or packaged file", "document", "medium", "T1204.002", "A file or object stored inside the document can be launched from it.", cfb.entries.filter(function (e) { return /Ole10Native|ObjectPool/i.test(e.path); }).map(function (e) { return e.path; }).slice(0, 5)));
    if (has(/EncryptedPackage/i)) res.notes.push("The document is encrypted (EncryptedPackage): content was not inspected.");
    return Promise.resolve();
  }
  function zipAnalysis(u8, res, cfg) {
    var z = parseZip(u8), fnd = res.findings; if (!z.ok) { res.notes.push("ZIP central directory not found (damaged or truncated)."); return Promise.resolve(); }
    var names = z.entries.map(function (e) { return e.name; }), has = function (rx) { return names.some(function (n) { return rx.test(n); }); };
    var kind = "archive", app = "";
    if (has(/^\[Content_Types\]\.xml$/)) { kind = "ooxml"; app = has(/^word\//) ? "Word" : has(/^xl\//) ? "Excel" : has(/^ppt\//) ? "PowerPoint" : "Office"; }
    else if (has(/^AndroidManifest\.xml$/) && has(/\.dex$/)) { kind = "apk"; app = "Android package"; }
    else if (has(/^META-INF\/MANIFEST\.MF$/)) { kind = "jar"; app = "Java archive"; }
    res.details.zip = { kind: kind, app: app, entries: z.entries.slice(0, 400).map(function (e) { var d = dangerousExt(e.name, cfg); return { name: e.name, size: e.usize, packed: e.csize, encrypted: e.encrypted, danger: d.dangerous ? d.desc : "" }; }), total: z.entries.length };
    res.type = Object.assign({}, res.type, { desc: kind === "ooxml" ? "Office Open XML document (" + app + ")" : kind === "apk" ? "Android APK package" : kind === "jar" ? "Java JAR archive" : "ZIP archive" });
    res.findings = fnd.concat(zipFindings(z, cfg, kind === "archive" ? "archive" : "other"));
    var jobs = [];
    if (kind === "jar") { var cls = names.filter(function (n) { return /\.class$/.test(n); }).length; res.notes.push("Java archive with " + cls + " class files. Argos does not decompile them; strings are scanned below."); }
    if (kind === "ooxml") {
      var macroNames = names.filter(function (n) { return /vbaProject\.bin$/i.test(n); }), xlm = names.filter(function (n) { return /^xl\/macrosheets\//i.test(n); });
      if (xlm.length) res.findings.push(F("xlm_macro_sheets", "Excel 4.0 (XLM) macro sheets", "document", "high", "T1059.005", "Old-style macro sheets are heavily used by malware because many scanners do not read them.", xlm.slice(0, 5)));
      if (has(/\/activeX\//i) || has(/\/embeddings\//i)) res.findings.push(F("ooxml_embedded", "ActiveX controls or embedded objects", "document", "medium", "T1204.002", "Embedded objects and ActiveX controls can carry or launch payloads.", names.filter(function (n) { return /activeX|embeddings/i.test(n); }).slice(0, 6)));
      if (/m$/i.test((res.name || "").split(".").pop()) && !macroNames.length) res.notes.push("The file extension suggests a macro-enabled document, but no macro project was found.");
      macroNames.forEach(function (mn) {
        var ent = z.entries.filter(function (e) { return e.name === mn; })[0]; jobs.push(zipRead(u8, ent, 8e6).then(function (b) { if (!b) { res.notes.push("vbaProject.bin could not be read (needs DecompressionStream support)."); return; } var cfb = parseCFB(b); if (cfb.ok) return officeMacros(cfb, true, res, cfg); }));
      });
      names.filter(function (n) { return /\.rels$/i.test(n); }).slice(0, 40).forEach(function (rn) {
        var ent = z.entries.filter(function (e) { return e.name === rn; })[0]; jobs.push(zipRead(u8, ent, 2e6).then(function (b) {
          if (!b) return; var t = utf8(b), ext = t.match(/<Relationship\b[^>]*TargetMode="External"[^>]*>/gi) || [];
          ext.forEach(function (r) { var tg = (/Target="([^"]*)"/.exec(r) || [])[1] || "", ty = (/Type="([^"]*)"/.exec(r) || [])[1] || "";
            if (/attachedTemplate|oleObject|frame|subDocument|externalLink/i.test(ty) && /^(?:https?|ftp|file|\\\\)/i.test(tg.replace(/&amp;/g, "&"))) res.findings.push(F("ooxml_remote_template", "Document loads remote content or template", "document", "high", "T1221", "A relationship points outside the file (" + ty.split("/").pop() + "). Template injection fetches malicious code from a server when the document opens.", [tg.slice(0, 200)]));
            if (/^https?:/i.test(tg)) res.iocs = mergeIocs(res.iocs, extractIOCs(tg, cfg)); });
        }));
      });
      names.filter(function (n) { return /^(?:word\/document|xl\/sharedStrings|word\/header\d?|word\/footer\d?)\.xml$/i.test(n); }).slice(0, 4).forEach(function (dn) {
        var ent = z.entries.filter(function (e) { return e.name === dn; })[0]; jobs.push(zipRead(u8, ent, 6e6).then(function (b) { if (!b) return; var t = utf8(b); if (/DDEAUTO|\bDDE\b\s*["']?\s*c:\\|instrText[^>]*>\s*DDE/i.test(t)) res.findings.push(F("ooxml_dde", "DDE field in document", "document", "high", "T1559.002", "A Dynamic Data Exchange field can start a command when the document opens.", [dn])); res.iocs = mergeIocs(res.iocs, extractIOCs(t.replace(/<[^>]+>/g, " "), cfg)); }));
      });
    }
    return Promise.all(jobs);
  }

  /* ---------- lookups in ARGOS-Data tagged shards ---------- */
  function lookupValues(values, fetchJSON, opts) {
    opts = opts || {}; var vals = uniq(values.map(function (v) { return String(v).toLowerCase(); })), cap = opts.max || 150, skipped = Math.max(0, vals.length - cap); vals = vals.slice(0, cap);
    var by = {}; vals.forEach(function (v) { var s = shard(v); (by[s] = by[s] || []).push(v); });
    var keys = Object.keys(by), found = {}, errors = 0, p = Promise.resolve();
    function worker(list) { return list.reduce(function (pr, s) { return pr.then(function () { return fetchJSON("data/ioc_tags/" + s + ".json").then(function (rows) { by[s].forEach(function (v) { if (rows && rows[v]) found[v] = rows[v]; }); }).catch(function () { errors++; }); }); }, Promise.resolve()); }
    var lanes = [[], [], [], [], [], []]; keys.forEach(function (k, i) { lanes[i % 6].push(k); });
    return Promise.all(lanes.map(worker)).then(function () { return { found: found, checked: vals.length, skipped: skipped, shardsFetched: keys.length, errors: errors }; });
  }
  function iocValuesForLookup(iocs, cfg) {
    var max = ((cfg.ioc || {}).max_lookup) || 150, v = [];
    (iocs.hashes || []).forEach(function (h) { v.push(h); }); (iocs.ips || []).forEach(function (h) { v.push(h); }); (iocs.domains || []).forEach(function (h) { v.push(h); }); (iocs.urls || []).forEach(function (h) { v.push(h); });
    return uniq(v);
  }
  function attachTags(res, lk) {
    res.tags = { checked: lk.checked, skipped: lk.skipped, errors: lk.errors, matches: [] };
    Object.keys(lk.found).forEach(function (v) { res.tags.matches.push({ value: v, row: lk.found[v] }); });
    var cnt = {}; res.tags.matches.forEach(function (m) { String(m.row.a || "").split(";").concat(String(m.row.f || "").split(";")).filter(Boolean).forEach(function (n) { cnt[n] = (cnt[n] || 0) + 1; }); });
    res.tags.names = Object.keys(cnt).sort(function (a, b) { return cnt[b] - cnt[a]; });
    res.datalab = res.tags.names.slice(0, 4).map(function (n) { return { q: n, why: "tagged actor or family" }; });
    var allCve = (res.iocs && res.iocs.cves || []).slice(0, 3).map(function (c) { return { q: c, why: "CVE found in the sample" }; });
    res.datalab = res.datalab.concat(allCve);
    if (!res.datalab.length && res.hashes && res.hashes.sha256) res.datalab.push({ q: res.hashes.sha256, why: "file hash" });
    if (res.tags.matches.length) { var hit = res.tags.matches.some(function (m) { return /^[a-f0-9]{32,64}$/.test(m.value); }); res.findings = res.findings || []; var f = F("argos_tagged", hit && res.kind === "file" ? "Hash or indicator is tagged in ARGOS-Data" : "Extracted indicator is tagged in ARGOS-Data", "intel", "high", "", "Published threat-intelligence lists name at least one value from this sample as malicious or tied to a threat actor or family. See the tagged matches for the source and licence.", res.tags.matches.slice(0, 6).map(function (m) { return m.row.t + " " + defangOne(m.value, m.row.t === "ipv4" ? "ips" : m.row.t === "url" ? "urls" : m.row.t === "domain" ? "domains" : "x") + " : " + [m.row.a, m.row.f].filter(Boolean).join(" / "); }), res.tags.matches.length); res.findings.unshift(f); res.verdict = scoreFindings(res.findings, res.cfgRef || {}); }
    return res;
  }
  function runLookups(res, fetchJSON, cfg) {
    var vals = []; if (res.hashes) ["sha256", "sha1", "md5"].forEach(function (k) { if (res.hashes[k]) vals.push(res.hashes[k]); });
    if (res.pe && res.pe.imphash) { } if (res.details && res.details.pe && res.details.pe.imphash) { }
    vals = vals.concat(iocValuesForLookup(res.iocs || {}, cfg));
    res.cfgRef = cfg; return lookupValues(vals, fetchJSON, { max: ((cfg.ioc || {}).max_lookup) || 150 }).then(function (lk) { var r = attachTags(res, lk); delete r.cfgRef; if (r.verdict === undefined) r.verdict = scoreFindings(r.findings || [], cfg); return r; });
  }
  function analyzeIndicators(text, opts) {
    var cfg = opts.cfg, iocs = extractIOCs(text, cfg), res = { kind: "indicators", findings: [], iocs: iocs, hashes: null };
    var vals = iocValuesForLookup(iocs, cfg).concat((text.match(/\b[a-f0-9]{64}\b|\b[a-f0-9]{40}\b|\b[a-f0-9]{32}\b/gi) || []).map(function (x) { return x.toLowerCase(); }));
    res.cfgRef = cfg; res.verdict = scoreFindings([], cfg);
    if (!opts.fetchJSON) return Promise.resolve(res);
    return lookupValues(vals, opts.fetchJSON, { max: (cfg.ioc || {}).max_lookup || 150 }).then(function (lk) { attachTags(res, lk); delete res.cfgRef; return res; });
  }

  /* ---------- reports ---------- */
  function summary(res) {
    if (res && typeof res.tool === "string" && res.generated && res.note && Array.isArray(res.findings)) return res; /* already a saved report */
    var out = { tool: "Argos Sentinel static analyzer " + VERSION, generated: new Date().toISOString(), note: "Static analysis is triage, not a verdict. False positives are possible; packed or heavily obfuscated samples are missed. Nothing was executed.", kind: res.kind, name: res.name, size: res.size, type: res.type && res.type.desc, language: res.lang, hashes: res.hashes, entropy: res.entropy && res.entropy.overall, verdict: res.verdict, findings: (res.findings || []).map(function (f) { return { id: f.id, title: f.title, severity: f.sev, category: f.cat, attack: f.attack, count: f.count, explanation: f.why, evidence: (f.matches || []).slice(0, 5).map(function (m) { return (m.line ? "line " + m.line + ": " : "") + m.text; }) }; }), indicators: res.iocs, tagged: res.tags ? res.tags.matches.map(function (m) { return { value: m.value, type: m.row.t, actors: m.row.a || "", families: m.row.f || "", attack: [m.row.g, m.row.s, m.row.q].filter(Boolean).join(";"), sources: m.row.so || "" }; }) : [], pe: res.details && res.details.pe && res.details.pe.ok ? { compiled: res.details.pe.compiled, machine: res.details.pe.machine, imphash: res.details.pe.imphash, sections: res.details.pe.sections.map(function (s) { return { name: s.name, entropy: s.entropy, flags: s.flags }; }), signed: res.details.pe.signature } : undefined };
    EXT.summary.forEach(function (fn) { try { fn(res, out); } catch (err) { /* extras never break a report */ } });
    return out;
  }
  function toJSON(res) { return JSON.stringify(summary(res), null, 2); }
  function toMarkdown(res) {
    var s = summary(res), L = []; L.push("# Static analysis report: " + (s.name || "pasted content")); L.push("");
    L.push("> " + s.note); L.push("");
    L.push("- Verdict: **" + (s.verdict ? s.verdict.label : "n/a") + "** (score " + (s.verdict ? s.verdict.score : 0) + "/100)"); if (s.type) L.push("- Type: " + s.type); if (s.language) L.push("- Language: " + s.language); if (s.size != null) L.push("- Size: " + s.size + " bytes"); if (s.entropy != null) L.push("- Entropy: " + s.entropy);
    if (s.hashes) Object.keys(s.hashes).forEach(function (k) { L.push("- " + k.toUpperCase() + ": `" + s.hashes[k] + "`"); });
    L.push(""); L.push("## Findings"); L.push("");
    if (!s.findings.length) L.push("No findings."); s.findings.forEach(function (f) { L.push("- **" + f.severity.toUpperCase() + "** " + f.title + (f.attack ? " (" + f.attack + ")" : "") + " x" + f.count + ": " + f.explanation); f.evidence.forEach(function (e) { L.push("    - `" + e.replace(/`/g, "'").slice(0, 200) + "`"); }); });
    L.push(""); L.push("## Indicators (defanged)"); L.push(""); var d = defangList(s.indicators || {}); if (!d.length) L.push("None extracted."); d.forEach(function (x) { L.push("- `" + x + "`"); });
    if (s.tagged.length) { L.push(""); L.push("## Tagged in ARGOS-Data"); L.push(""); s.tagged.forEach(function (t) { L.push("- `" + defangOne(t.value, t.type === "ipv4" ? "ips" : t.type === "url" ? "urls" : t.type === "domain" ? "domains" : "x") + "` " + t.type + ": " + [t.actors, t.families].filter(Boolean).join(" / ") + " (sources: " + t.sources + ")"); }); }
    EXT.md.forEach(function (fn) { try { fn(s, L); } catch (err) { /* ignore */ } });
    L.push(""); L.push("_Generated " + s.generated + " by " + s.tool + ". Nothing was executed._"); return L.join("\n");
  }

  function loadRules(fetchJSON, url) { return fetchJSON(url || "analyze_rules.json"); }

  return {
    VERSION: VERSION, SEV: SEV, md5: md5, sha: sha, hashAll: hashAll, fnv: fnv, shard: shard, entropy: entropy, entropyMap: entropyMap, detectType: detectType,
    extractStrings: extractStrings, extractIOCs: extractIOCs, refang: refang, defangOne: defangOne, defangList: defangList, parsePE: parsePE, parseELF: parseELF, parseMachO: parseMachO, parseZip: parseZip, parseCFB: parseCFB, ovbaDecompress: ovbaDecompress,
    detectLang: detectLang, scanRules: scanRules, decodeLayers: decodeLayers, findDecodables: findDecodables, scoreFindings: scoreFindings, analyzeText: analyzeText, analyzeBytes: analyzeBytes, analyzeIndicators: analyzeIndicators,
    lookupValues: lookupValues, runLookups: runLookups, toJSON: toJSON, toMarkdown: toMarkdown, summary: summary, loadRules: loadRules, pdfScan: pdfScan, b64bytes: b64bytes, isPrivateIp: isPrivateIp, compileRules: compileRules, use: use, ext: EXT,
    h: { F: F, utf8: utf8, latin1: latin1, uniq: uniq, md5: md5, entropy: entropy, mergeIocs: mergeIocs, extractIOCs: extractIOCs, dangerousExt: dangerousExt, zipRead: zipRead, parseZip: parseZip, parseCFB: parseCFB, analyzeText: analyzeText, scanRules: scanRules, detectType: detectType, startsWith: startsWith, defangList: defangList, fnv: fnv, SEV: SEV, sortFindings: sortFindings, scoreFindings: scoreFindings, extractStrings: extractStrings }
  };
});
