/* More static document and installer checks for the Argos analyzer: MSI custom actions (string pool and table rows),
   RTF embedded objects (hex-decoded), legacy Excel 4.0 macro sheets (BIFF) and Microsoft Cabinet listings.
   Everything here only READS bytes: nothing is run, opened or unpacked to disk. */
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory();
  else { root.ArgosAnalyzeParts = root.ArgosAnalyzeParts || {}; root.ArgosAnalyzeParts.docs = factory(); }
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";
  var H = null;
  function u16(b, o) { return b[o] | (b[o + 1] << 8); }
  function u32(b, o) { return (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0; }
  function ascii(b, s, e) { var o = ""; for (var i = s; i < e && i < b.length; i++) o += String.fromCharCode(b[i]); return o; }
  function textFindings(res, cfg, text, via) {
    if (!text || !text.trim()) return;
    var sr = H.analyzeText(text, { cfg: cfg, name: "", noDecode: false });
    sr.findings.forEach(function (f) { f.matches.forEach(function (m) { m.via = via; }); f.via = via; res.findings.push(f); });
    res.iocs = H.mergeIocs(res.iocs, sr.iocs);
  }

  /* ---------- MSI: string pool and the CustomAction table ---------- */
  var CA_KIND = {
    1: ["DLL from the Binary table", "dll"], 2: ["program from the Binary table", "exe"], 5: ["JScript from the Binary table", "script"], 6: ["VBScript from the Binary table", "script"],
    17: ["DLL installed with the product", "dll"], 18: ["installed program", "exe"], 21: ["JScript file", "script"], 22: ["VBScript file", "script"],
    34: ["program with a working directory", "exe"], 35: ["set directory", "data"], 37: ["inline JScript", "script"], 38: ["inline VBScript", "script"],
    50: ["program named by a property", "exe"], 51: ["set property", "data"], 53: ["JScript from a property", "script"], 54: ["VBScript from a property", "script"]
  };
  var INTERP = /(?:^|[\\/\s"'])(?:cmd|powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32|msiexec|certutil|bitsadmin|curl|wmic|msbuild|installutil|cmstp|schtasks|bash|wsl)(?:\.exe)?(?=$|[\s"'])/i;

  function stringPool(cfb, byName) {
    var pe = byName["!_StringPool"], de = byName["!_StringData"]; if (!pe || !de) return null;
    var pb = cfb.read(pe), db = cfb.read(de); if (!pb || !db || pb.length < 8) return null;
    var wide = !!(u32(pb, 0) & 0x80000000), strs = [null], off = 0, i = 4, guard = 0;
    while (i + 4 <= pb.length && guard++ < 400000) {
      var len = u16(pb, i), ref = u16(pb, i + 2); i += 4;
      if (len === 0 && ref !== 0 && i + 4 <= pb.length) { len = ((ref << 16) | u16(pb, i)) >>> 0; ref = u16(pb, i + 2); i += 4; }
      if (len === 0 && ref === 0) { strs.push(""); continue; }
      if (off + len > db.length) { strs.push(""); break; }
      strs.push(H.utf8(db.subarray(off, off + len))); off += len;
    }
    return { strs: strs, w: wide ? 3 : 2 };
  }
  function readIdx(b, p, w) { return w === 3 ? b[p] | (b[p + 1] << 8) | (b[p + 2] << 16) : b[p] | (b[p + 1] << 8); }

  function customActions(cfb, byName, pool) {
    var e = byName["!CustomAction"]; if (!e || !pool) return [];
    var b = cfb.read(e); if (!b || !b.length) return []; var w = pool.w, n = pool.strs.length;
    function layout(ext) {
      var rs = 3 * w + 2 + (ext ? 4 : 0); if (b.length % rs) return null; var rows = b.length / rs; if (!rows || rows > 20000) return null;
      var cA = 0, cT = rows * w, cS = cT + rows * 2, cG = cS + rows * w, cE = cG + rows * w, out = [];
      for (var r = 0; r < rows; r++) {
        var a = readIdx(b, cA + r * w, w), ty = u16(b, cT + r * 2), s = readIdx(b, cS + r * w, w), t = readIdx(b, cG + r * w, w);
        if (a >= n || s >= n || t >= n || ty < 0x8000) return null;
        out.push({ action: pool.strs[a] || "", type: ty - 0x8000, source: pool.strs[s] || "", target: pool.strs[t] || "", ext: ext ? (u32(b, cE + r * 4) - 0x80000000) | 0 : 0 });
      }
      return out;
    }
    return layout(true) || layout(false) || [];
  }

  function msiDeep(u8, res, cfg) {
    var cfb = H.parseCFB(u8); if (!cfb.ok || !res.details || !res.details.msi) return;
    var byName = {}; cfb.entries.forEach(function (e) { if (e.type === 2) byName[root_msiName(e.name)] = e; });
    var pool = stringPool(cfb, byName), cas = customActions(cfb, byName, pool); if (!cas.length) return;
    var F = H.F, scripts = [], cmds = [], nosys = 0, list = [];
    cas.slice(0, 400).forEach(function (c) {
      var base = c.type & 0x3f, k = CA_KIND[base] || ["type " + c.type, "other"], sys = !!(c.type & 0x800);
      if (sys) nosys++;
      list.push({ action: c.action, kind: k[0], deferred: !!(c.type & 0x400), system: sys, source: c.source.slice(0, 120), target: c.target.slice(0, 200) });
      var via = "MSI custom action " + c.action;
      if (k[1] === "script") {
        scripts.push(c.action + " (" + k[0] + ")");
        if (base === 37 || base === 38) textFindings(res, cfg, c.target, via);
        else if (base === 5 || base === 6) { var bin = byName["Binary." + c.source]; var bb = bin && cfb.read(bin); if (bb && bb.length < 2e6) textFindings(res, cfg, H.utf8(bb), via); }
        else textFindings(res, cfg, c.source + " " + c.target, via);
      } else if (k[1] === "exe") {
        var line = c.source + " " + c.target; if (INTERP.test(line)) cmds.push(c.action + ": " + line.trim().slice(0, 160)); textFindings(res, cfg, line, via);
      }
    });
    res.details.msi.customActions = list.slice(0, 60); res.details.msi.customActionCount = cas.length;
    if (scripts.length) res.findings.push(F("msi_ca_script", "Installer runs script custom actions", "document", "medium", "T1218.007", "VBScript and JScript custom actions run during install, often with SYSTEM rights. Few legitimate installers need them, and attackers like them because the text is easy to hide.", scripts.slice(0, 8), scripts.length));
    if (cmds.length) res.findings.push(F("msi_ca_interpreter", "Installer custom action starts a command interpreter", "document", "high", "T1218.007", "A custom action launches cmd, PowerShell, mshta, rundll32 or a similar tool. That is how an MSI becomes a downloader or dropper. Check the command text.", cmds.slice(0, 8), cmds.length));
    if (nosys && (scripts.length || cmds.length)) res.notes.push(nosys + " custom action" + (nosys === 1 ? " is" : "s are") + " set to run without user impersonation (as SYSTEM).");
  }
  var root_msiName = function (s) { return s; };

  /* ---------- RTF: decode \objdata hex ---------- */
  function hexDecode(s, cap) {
    var o = [], hi = -1;
    for (var i = 0; i < s.length && o.length < cap; i++) {
      var c = s.charCodeAt(i), v = c >= 48 && c <= 57 ? c - 48 : c >= 97 && c <= 102 ? c - 87 : c >= 65 && c <= 70 ? c - 55 : -1;
      if (v < 0) continue; if (hi < 0) hi = v; else { o.push((hi << 4) | v); hi = -1; }
    }
    return new Uint8Array(o);
  }
  function rtfDeep(u8, res, cfg) {
    var F = H.F, txt = ascii(u8, 0, Math.min(u8.length, 30e6)), re = /\\objdata\b/gi, m, seen = 0, found = [];
    while ((m = re.exec(txt)) && seen < 12) {
      seen++; var s = m.index + m[0].length, e = txt.indexOf("}", s); if (e < 0) e = Math.min(txt.length, s + 4e6);
      var blob = hexDecode(txt.slice(s, Math.min(e, s + 4e6)), 2e6); if (blob.length < 16) continue;
      var head = ascii(blob, 0, Math.min(blob.length, 4096)), info = { size: blob.length, kinds: [] };
      for (var i = 0; i + 2 < blob.length && i < blob.length; i++) { if (blob[i] === 0x4d && blob[i + 1] === 0x5a && i + 64 < blob.length && /PE\0\0/.test(ascii(blob, u32(blob, i + 60) + i, u32(blob, i + 60) + i + 4))) { info.kinds.push("pe"); break; } }
      if (/\x02\xce\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46/.test(head) || /Equation\.[23]/i.test(head)) info.kinds.push("equation");
      if (/\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1/.test(ascii(blob, 0, blob.length > 200000 ? 200000 : blob.length))) info.kinds.push("ole");
      var pk = /[\w\\:. $%-]{2,80}\.(?:exe|scr|js|jse|vbs|vbe|bat|cmd|ps1|hta|dll|lnk|msi|wsf)\b/i.exec(head); if (pk) { info.kinds.push("package"); info.file = pk[0].slice(0, 100); }
      if (/\x01Ole10Native|Package/.test(head)) info.kinds.push("package");
      found.push(info);
      if (info.kinds.indexOf("package") > -1 || info.kinds.indexOf("ole") > -1) { var t = H.latin1 ? H.latin1(blob, 0, Math.min(blob.length, 300000)) : ascii(blob, 0, Math.min(blob.length, 300000)); if (/powershell|cmd\.exe|mshta|wscript|certutil|http/i.test(t)) textFindings(res, cfg, t.replace(/[^\x20-\x7e\r\n\t]+/g, " "), "RTF object " + seen); }
    }
    if (!found.length) return; res.details.rtf = Object.assign({}, res.details.rtf, { objects: found.slice(0, 12) });
    var pes = found.filter(function (f) { return f.kinds.indexOf("pe") > -1; }), eq = found.filter(function (f) { return f.kinds.indexOf("equation") > -1; }), pkg = found.filter(function (f) { return f.kinds.indexOf("package") > -1; });
    if (pes.length) res.findings.push(F("rtf_embedded_pe", "RTF hides a Windows program inside an object", "document", "high", "T1204.002", "After decoding the object data, a Windows executable header is present. Documents do not need to carry programs.", pes.map(function (p) { return "object of " + p.size + " bytes"; }).slice(0, 4)));
    if (eq.length) res.findings.push(F("rtf_equation_object", "RTF object is an Equation Editor object", "document", "high", "T1203", "Equation Editor objects are the delivery route for several well-known Office exploits. Current Office no longer ships that component, so a modern document has no reason to carry one.", ["Equation Editor class id in " + eq.length + " object(s)"]));
    if (pkg.length && !pes.length) res.findings.push(F("rtf_package_object", "RTF carries a packaged file", "document", pkg.some(function (p) { return p.file; }) ? "high" : "medium", "T1204.002", "A Package or Ole10Native object holds a whole file that opens when the reader double-clicks the object.", pkg.map(function (p) { return p.file || "package object"; }).slice(0, 4)));
  }

  /* ---------- legacy Excel (BIFF): macro sheets ---------- */
  function biffDeep(u8, res, cfg) {
    var cfb = H.parseCFB(u8); if (!cfb.ok) return; var e = cfb.entries.filter(function (x) { return x.type === 2 && /^(?:Workbook|Book)$/.test(x.name); })[0]; if (!e) return;
    var b = cfb.read(e); if (!b || b.length < 8 || b.length > 40e6) return; var F = H.F, pos = 0, sheets = [], depth = 0, guard = 0;
    while (pos + 4 <= b.length && guard++ < 200000) {
      var t = u16(b, pos), l = u16(b, pos + 2), d = pos + 4; if (d + l > b.length) break;
      if (t === 0x0809) { depth++; if (depth > 1) break; }
      else if (t === 0x000a) break;
      else if (t === 0x0085 && l >= 8) {
        var st = b[d + 4], ty = b[d + 5], cch = b[d + 6], wide = b[d + 7] & 1, nm = "";
        for (var i = 0; i < cch && d + 8 + (wide ? i * 2 + 1 : i) < d + l; i++) nm += wide ? String.fromCharCode(u16(b, d + 8 + i * 2)) : String.fromCharCode(b[d + 8 + i]);
        sheets.push({ name: nm.slice(0, 60), state: st === 0 ? "visible" : st === 1 ? "hidden" : st === 2 ? "very hidden" : "state " + st, type: ty === 0 ? "worksheet" : ty === 1 ? "Excel 4.0 macro sheet" : ty === 2 ? "chart" : ty === 6 ? "VBA module" : "type " + ty });
      }
      pos = d + l;
    }
    if (!sheets.length) return; res.details.excel = { sheets: sheets.slice(0, 60) };
    var xlm = sheets.filter(function (s) { return s.type === "Excel 4.0 macro sheet"; });
    if (!xlm.length) return;
    var hid = xlm.filter(function (s) { return s.state !== "visible"; }), low = ascii(b, 0, Math.min(b.length, 4e6)), u = ""; for (var k = 0; k + 1 < Math.min(b.length, 4e6) && u.length < 2e6; k += 2) { var c = b[k] | (b[k + 1] << 8); u += c > 31 && c < 127 ? String.fromCharCode(c) : "\u0000"; }
    var hay = low + " " + u.replace(/\u0000+/g, " "), api = (hay.match(/URLDownloadToFile[AW]?|ShellExecute[AW]?|WinExec|CreateProcess[AW]?|VirtualAlloc|WriteProcessMemory|Auto_Open|Auto_Close|Workbook_Open|REGISTER|EXEC\(|CALL\(/gi) || []).map(function (x) { return x.toLowerCase(); });
    var evid = xlm.map(function (s) { return s.name + " (" + s.state + ")"; }).slice(0, 6).concat(api.length ? ["calls and names seen: " + H.uniq(api).slice(0, 8).join(", ")] : []);
    res.findings.push(F("xls_xlm_macro", hid.length ? "Hidden Excel 4.0 macro sheet" : "Excel 4.0 macro sheet", "document", hid.length || api.length ? "high" : "medium", "T1059", "Excel 4.0 (XLM) macros live in a special sheet, run without VBA and are often kept hidden so scanners that only look for VBA miss them. Few current workbooks use them.", evid, xlm.length));
  }

  /* ---------- Microsoft Cabinet listing ---------- */
  function cabDeep(u8, res, cfg) {
    if (u8.length < 36 || ascii(u8, 0, 4) !== "MSCF") return; var F = H.F, cf = u16(u8, 28), off = u32(u8, 16), names = [], p = off, guard = 0;
    while (guard++ < Math.min(cf, 5000) && p + 16 < u8.length) {
      var attr = u16(u8, p + 14), s = p + 16, e = s; while (e < u8.length && u8[e] !== 0 && e - s < 255) e++;
      names.push((attr & 0x80) ? H.utf8(u8.subarray(s, e)) : ascii(u8, s, e)); p = e + 1;
    }
    if (!names.length) return; res.details.cab = { files: cf, listed: names.slice(0, 200), folders: u16(u8, 26) };
    var bad = [], dbl = []; names.forEach(function (n) { var d = H.dangerousExt(n.replace(/\\/g, "/"), cfg); if (d.dangerous) bad.push(n); if (d.doubleExt) dbl.push(n); });
    if (dbl.length) res.findings.push(F("cab_double_ext", "Cabinet holds a double-extension program", "archive", "high", "T1036.007", "A name such as invoice.pdf.exe hides what the file really is.", dbl.slice(0, 8), dbl.length));
    else if (bad.length) res.findings.push(F("cab_program", "Cabinet holds programs or scripts", "archive", bad.length === names.length && bad.some(function (n) { return /\.(?:inf|exe)$/i.test(n); }) ? "medium" : "low", "T1204.002", "The cabinet contains " + bad.length + " file(s) that can run on Windows. Installers and drivers use cabinets legitimately, so check where it came from.", bad.slice(0, 8), bad.length));
    if (names.some(function (n) { return /\.inf$/i.test(n); }) && names.some(function (n) { return /\.(?:exe|dll|sct|js|vbs)$/i.test(n); })) res.notes.push("The cabinet pairs an .inf file with a program or script: this is the layout used by setup-API and installer abuse. Check the .inf first.");
  }

  function install(AN, nameDecoder) {
    H = AN.h; if (nameDecoder) root_msiName = nameDecoder;
    AN.use({
      ole: function (u8, res, cfg) { msiDeep(u8, res, cfg); biffDeep(u8, res, cfg); },
      rtf: function (u8, res, cfg) { rtfDeep(u8, res, cfg); },
      archive: function (u8, res, cfg) { if (res.type && res.type.type === "cab") cabDeep(u8, res, cfg); }
    });
  }
  return { install: install, hexDecode: hexDecode };
});
