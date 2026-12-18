/* Extra file-format checks for the Argos static analyzer: Windows shortcuts (LNK), ISO images, OneNote, MSI installers,
   Java and Android packages, .NET metadata and nested archives. Everything here only READS bytes: nothing is run, opened or unpacked to disk. */
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory();
  else { root.ArgosAnalyzeParts = root.ArgosAnalyzeParts || {}; root.ArgosAnalyzeParts.formats = factory(); }
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";
  var H = null; /* helpers from the engine, set by install() */
  function dv(u8) { return new DataView(u8.buffer, u8.byteOffset, u8.byteLength); }
  function hex(b) { var s = ""; for (var i = 0; i < b.length; i++) s += (b[i] < 16 ? "0" : "") + b[i].toString(16); return s; }
  function guidStr(b) { var h = hex(b); return (h.slice(6, 8) + h.slice(4, 6) + h.slice(2, 4) + h.slice(0, 2) + "-" + h.slice(10, 12) + h.slice(8, 10) + "-" + h.slice(14, 16) + h.slice(12, 14) + "-" + h.slice(16, 20) + "-" + h.slice(20, 32)).toUpperCase(); }
  function find(u8, pat, from, to) { var n = Math.min(u8.length, to || u8.length) - pat.length; outer: for (var i = from || 0; i <= n; i++) { if (u8[i] !== pat[0]) continue; for (var j = 1; j < pat.length; j++) if (u8[i + j] !== pat[j]) continue outer; return i; } return -1; }
  function textOf(u8, uni) { if (!uni) { var s = ""; for (var i = 0; i < u8.length; i++) s += String.fromCharCode(u8[i]); return s; } var o = ""; for (var k = 0; k + 1 < u8.length; k += 2) o += String.fromCharCode(u8[k] | (u8[k + 1] << 8)); return o; }

  /* run the script rules over a short piece of text found inside a file, and mark where it came from */
  function textFindings(res, cfg, text, via, name) {
    if (!text || !text.trim()) return;
    var sr = H.analyzeText(text, { cfg: cfg, name: name || "", noDecode: false }); sr.findings.forEach(function (f) { f.matches.forEach(function (m) { m.via = via; }); res.findings.push(f); });
    res.iocs = H.mergeIocs(res.iocs, sr.iocs);
  }

  /* ---------- Windows shortcut (.lnk) ---------- */
  var INTERP = /(?:^|[\\/])(?:cmd|powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32|msiexec|certutil|bitsadmin|forfiles|curl|wmic|msbuild|installutil|cmstp|conhost|explorer|schtasks|bash|wsl)(?:\.exe)?$/i;
  function parseLNK(u8) {
    var n = u8.length, r = { ok: false }; if (n < 76 || dv(u8).getUint32(0, true) !== 0x4c) return r;
    var d = dv(u8), fl = d.getUint32(0x14, true), p = 76; r.flags = fl; r.size = d.getUint32(0x34, true); r.show = d.getUint32(0x3c, true); r.ok = true;
    var uni = !!(fl & 0x80);
    if (fl & 1) { if (p + 2 > n) return r; p += 2 + d.getUint16(p, true); }
    if (fl & 2) {
      if (p + 28 > n) return r; var lis = d.getUint32(p, true), lif = d.getUint32(p + 8, true), lbo = d.getUint32(p + 16, true), cps = d.getUint32(p + 24, true);
      if (lif & 1 && lbo && p + lbo < n) { var e = p + lbo; while (e < n && u8[e] !== 0 && e - p - lbo < 520) e++; r.target = textOf(u8.subarray(p + lbo, e)); if (cps && p + cps < n) { var e2 = p + cps; while (e2 < n && u8[e2] !== 0 && e2 - p - cps < 260) e2++; r.target += textOf(u8.subarray(p + cps, e2)); } }
      p += lis;
    }
    function str() { if (p + 2 > n) return null; var c = d.getUint16(p, true); p += 2; var len = uni ? c * 2 : c; if (len > 65535 * 2 || p + len > n) { p = n; return null; } var s = textOf(u8.subarray(p, p + len), uni); p += len; return s; }
    if (fl & 4) r.name = str(); if (fl & 8) r.relative = str(); if (fl & 0x10) r.workdir = str(); if (fl & 0x20) r.args = str(); if (fl & 0x40) r.icon = str();
    /* extra data blocks */
    while (p + 8 <= n) { var bs = d.getUint32(p, true); if (bs < 4) { p += 4; break; } var sig = d.getUint32(p + 4, true); if (bs < 8 || p + bs > n) break; if (sig === 0xA0000003 && bs >= 0x60) { r.machine = textOf(u8.subarray(p + 16, p + 32)).replace(/\0.*$/, ""); r.droid = guidStr(u8.subarray(p + 64, p + 80)); } p += bs; }
    r.parsedEnd = p; if (n - p >= 16) r.trailing = { offset: p, size: n - p };
    return r;
  }
  function lnkAnalysis(u8, res, cfg) {
    var l = parseLNK(u8); if (!l.ok) return; res.details.lnk = { target: l.target || "", relative: l.relative || "", args: l.args || "", workdir: l.workdir || "", icon: l.icon || "", show: l.show, machine: l.machine || "", droid: l.droid || "", trailing: l.trailing || null };
    var tgt = (l.target || l.relative || "").trim(), F = H.F, args = (l.args || "");
    if (INTERP.test(tgt.replace(/["']/g, "")) || (!tgt && /^(?:cmd|powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32)\b/i.test(args))) res.findings.push(F("lnk_interpreter", "Shortcut launches a command interpreter or system tool", "document", args ? "high" : "medium", "T1204.002", "The shortcut points at " + (tgt.split(/[\\/]/).pop() || "a tool") + (args ? " with arguments" : "") + ". Real shortcuts open documents or programs; a shortcut that runs cmd, PowerShell, mshta or rundll32 is a classic phishing payload.", [tgt + (args ? " " + args.slice(0, 200) : "")]));
    if (args.length > 260) res.findings.push(F("lnk_long_args", "Very long command line inside a shortcut", "document", "medium", "T1204.002", "The arguments are " + args.length + " characters. Shortcuts that carry a whole script or an encoded payload in their arguments are used to deliver malware.", [args.slice(0, 160) + "…"]));
    if (l.show === 7 || l.show === 2) res.findings.push(F("lnk_hidden_window", "Shortcut starts its program minimized", "document", "low", "T1564.003", "A shortcut that starts minimized keeps the user from seeing the command run.", ["ShowCommand " + l.show]));
    if (/(?:shell32|imageres|moricons)\.dll|\.(?:ico|pdf|docx?|xlsx?|jpg|png|txt)(?:,\s*-?\d+)?$/i.test((l.icon || "").trim()) && INTERP.test(tgt.replace(/["']/g, ""))) res.findings.push(F("lnk_icon_disguise", "Shortcut icon disguises a command as a document or folder", "document", "medium", "T1036.008", "The icon makes the shortcut look like a document or folder while it actually runs a tool.", [l.icon]));
    if (l.trailing && l.trailing.size >= 1024) {
      var tr = u8.subarray(l.trailing.offset, Math.min(u8.length, l.trailing.offset + 8e6)), ty = H.detectType(tr, ""), en = H.entropy(tr);
      res.findings.push(F("lnk_trailing_data", "Extra data appended after the shortcut structure", "document", "medium", "T1027.009", "A shortcut file is normally small and ends with its own structures. " + l.trailing.size.toLocaleString() + " extra bytes (" + ty.desc + ", entropy " + en + ") follow it. Attackers hide scripts and archives there.", [l.trailing.size + " bytes at offset " + l.trailing.offset]));
      if (ty.family === "text") textFindings(res, cfg, H.utf8(tr), "data appended to the shortcut");
    }
    textFindings(res, cfg, [tgt, args, l.workdir].filter(Boolean).join(" "), "shortcut command line", "shortcut.cmd");
    if (l.machine) res.notes.push("Shortcut was created on a computer named “" + l.machine + "” (from its tracker block): a pivot for related samples, not proof of who built it.");
  }

  /* ---------- ISO 9660 images ---------- */
  function isoAnalysis(u8, res, cfg) {
    if (!(u8.length > 0x8800 && u8[0x8001] === 0x43 && u8[0x8002] === 0x44 && u8[0x8003] === 0x30)) return;
    var d = dv(u8), SEC = 2048, joliet = -1, pvd = -1;
    for (var s = 16; s < 40 && (s + 1) * SEC <= u8.length; s++) { var o = s * SEC, t = u8[o]; if (t === 255) break; if (t === 1 && pvd < 0) pvd = o; if (t === 2 && u8[o + 88] === 0x25 && u8[o + 89] === 0x2f) joliet = o; }
    var vd = joliet >= 0 ? joliet : pvd; if (vd < 0) return;
    var files = [], count = 0, seenDir = {};
    function name(o, len, j) { if (j) { var s2 = ""; for (var i = 0; i + 1 < len; i += 2) s2 += String.fromCharCode((u8[o + i] << 8) | u8[o + i + 1]); return s2.replace(/;\d+$/, ""); } return textOf(u8.subarray(o, o + len)).replace(/;\d+$/, ""); }
    (function walk(lba, size, path, depth) {
      if (depth > 6 || seenDir[lba] || count > 4000) return; seenDir[lba] = 1; var base = lba * SEC, end = Math.min(u8.length, base + Math.min(size, 4e6)), p = base;
      while (p < end) {
        var len = u8[p]; if (!len) { p = Math.ceil((p + 1) / SEC) * SEC; continue; } if (p + 33 > end) break;
        var el = d.getUint32(p + 2, true), esz = d.getUint32(p + 10, true), fl = u8[p + 25], nl = u8[p + 32]; if (nl === 0 || (nl === 1 && (u8[p + 33] === 0 || u8[p + 33] === 1))) { p += len; continue; }
        var nm = name(p + 33, nl, joliet >= 0); count++;
        if (fl & 2) walk(el, esz, path + nm + "/", depth + 1); else files.push({ name: path + nm, size: esz, lba: el });
        p += len;
      }
    })(d.getUint32(vd + 158, true), d.getUint32(vd + 166, true), "", 0);
    var F = H.F, dang = [], dbl = [];
    files.forEach(function (f) { var de = H.dangerousExt(f.name, cfg); if (de.dangerous) dang.push(f.name + " (" + de.desc + ")"); if (de.doubleExt) dbl.push(f.name); });
    res.details.iso = { files: files.slice(0, 300).map(function (f) { return { name: f.name, size: f.size }; }), count: files.length, joliet: joliet >= 0 };
    res.type = Object.assign({}, res.type, { desc: "ISO 9660 disk image (" + files.length + " file" + (files.length === 1 ? "" : "s") + ")" });
    res.findings.push(F("iso_container", "Disk image used as a container", "archive", dang.length ? "medium" : "low", "T1553.005", "Windows mounts ISO images as a drive. Files inside historically did not get the Mark-of-the-Web flag, so ISO is a common way to slip programs past download warnings.", [files.length + " files"].concat(dang.slice(0, 6))));
    if (dbl.length) res.findings.push(F("zip_double_ext", "Double extension (document name hiding a program)", "archive", "high", "T1036.007", "Names like invoice.pdf.exe rely on Windows hiding the real extension.", dbl.slice(0, 10), dbl.length));
    var lk = files.filter(function (f) { return /\.lnk$/i.test(f.name); }), ex = files.filter(function (f) { return /\.(?:exe|dll|js|jse|vbs|vbe|hta|bat|cmd|ps1|scr|wsf)$/i.test(f.name); });
    if (lk.length && (ex.length || files.length <= 6)) res.findings.push(F("iso_lnk_lure", "Disk image with a shortcut and a hidden payload layout", "archive", "high", "T1204.002", "A shortcut next to a program or script inside an ISO is a very common phishing layout: the user double-clicks the shortcut, which starts the payload.", lk.concat(ex).slice(0, 6).map(function (f) { return f.name; })));
  }

  /* ---------- OneNote ---------- */
  var ONE_SIG = [0xE4, 0x52, 0x5C, 0x7B, 0x8C, 0xD8, 0xA7, 0x4D, 0xAE, 0xB1, 0x53, 0x78, 0xD0, 0x29, 0x96, 0xD3];
  var ONE_FILE = [0xE7, 0x16, 0xE3, 0xBD, 0x65, 0x26, 0x11, 0x45, 0xA4, 0xC4, 0x8D, 0x4D, 0x0B, 0x7A, 0x9E, 0xAC];
  function oneAnalysis(u8, res, cfg) {
    var F = H.F, d = dv(u8), pos = 0, items = [];
    while (items.length < 60) {
      var i = find(u8, ONE_FILE, pos); if (i < 0) break; pos = i + 16; if (i + 36 > u8.length) break;
      var lo = d.getUint32(i + 16, true), hi = d.getUint32(i + 20, true); if (hi || lo > u8.length - i - 36 || lo === 0) continue;
      var data = u8.subarray(i + 36, i + 36 + lo), ty = H.detectType(data.subarray(0, Math.min(data.length, 65536)), ""), head = textOf(data.subarray(0, Math.min(data.length, 600)));
      var kind = ty.family === "pe" ? "Windows program" : ty.family === "lnk" ? "shortcut" : ty.family === "ole" ? "legacy Office/MSI file" : ty.family === "zip" ? "ZIP archive" : /<hta:application|<script|<html/i.test(head) ? "HTML/HTA script" : /^\s*(?:@echo|set |powershell|cmd|\$|function |var |dim |on error|wscript|<job|<\?xml)/i.test(head) ? "script" : ty.desc;
      items.push({ offset: i + 36, size: lo, type: ty.type, kind: kind, md5: lo <= 32e6 ? H.md5(data) : "", entropy: H.entropy(data.subarray(0, Math.min(data.length, 1e6))), head: data.subarray(0, 4), script: ty.family === "text" || /script|HTA/.test(kind) });
      pos = i + 36 + lo;
    }
    res.details.onenote = { embedded: items.map(function (x) { return { offset: x.offset, size: x.size, kind: x.kind, md5: x.md5 }; }) };
    res.type = Object.assign({}, res.type, { desc: "Microsoft OneNote section (" + items.length + " embedded file" + (items.length === 1 ? "" : "s") + ")" });
    var risky = items.filter(function (x) { return /program|shortcut|script|HTA|legacy Office/.test(x.kind); });
    if (items.length) res.findings.push(F("onenote_embedded", "OneNote page with attached files", "document", risky.length ? "high" : "low", "T1204.002", "OneNote lets people attach files that open with a double-click. Attackers hide a program or script under a fake button. " + (risky.length ? "At least one attachment is executable or script content." : "The attachments are not executable types."), items.slice(0, 6).map(function (x) { return x.kind + ", " + x.size + " bytes, md5 " + x.md5; }), items.length));
    items.filter(function (x) { return x.script && x.size < 2e6; }).slice(0, 6).forEach(function (x) { textFindings(res, cfg, H.utf8(u8.subarray(x.offset, x.offset + x.size)), "OneNote attachment at offset " + x.offset); });
    if (items.some(function (x) { return x.type === "pe"; })) res.notes.push("An embedded Windows program was found. Extract it from the hex view or save the attachment in a safe environment and analyse it as its own file; Argos does not unpack it.");
  }

  /* ---------- MSI installers (OLE with encoded table names) ---------- */
  var MSI_AL = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._";
  function msiName(s) {
    var o = ""; for (var i = 0; i < s.length; i++) { var c = s.charCodeAt(i); if (c === 0x4840) o += "!"; else if (c >= 0x3800 && c < 0x4800) { var v = c - 0x3800; o += MSI_AL[v & 63] + MSI_AL[(v >> 6) & 63]; } else if (c >= 0x4800 && c < 0x4840) o += MSI_AL[c - 0x4800]; else o += s[i]; }
    return o;
  }
  function msiAnalysis(u8, res, cfg) {
    var cfb = H.parseCFB(u8); if (!cfb.ok) return; var names = cfb.entries.filter(function (e) { return e.type === 2; }).map(function (e) { return { dec: msiName(e.name), e: e }; });
    if (!names.some(function (x) { return /[\u3800-\u4840]/.test(x.e.name); })) return;
    var F = H.F, tables = names.filter(function (x) { return x.dec.charAt(0) === "!"; }).map(function (x) { return x.dec.slice(1); }), bins = names.filter(function (x) { return /^Binary\./.test(x.dec); });
    res.details.msi = { tables: tables.slice(0, 80), binaries: bins.length };
    res.type = Object.assign({}, res.type, { desc: "Windows Installer package (MSI)" }); res.details.ole = res.details.ole || {}; res.details.ole.app = "Windows Installer";
    res.findings.push(F("msi_package", "Windows Installer package", "document", "low", "T1218.007", "MSI files run with installer privileges and can start programs, scripts and DLLs through custom actions. Legitimate software uses them too.", ["tables: " + tables.slice(0, 12).join(", ")]));
    if (tables.indexOf("CustomAction") > -1) res.findings.push(F("msi_custom_actions", "Installer contains custom actions", "document", "medium", "T1218.007", "Custom actions run code during install (scripts, DLL functions, commands). Review them in a table viewer such as Orca. Argos reads the strings below for commands.", ["CustomAction table present"]));
    var exeBins = bins.filter(function (x) { var b = cfb.read(x.e); return b && b.length > 2 && b[0] === 0x4d && b[1] === 0x5a; });
    if (exeBins.length) res.findings.push(F("msi_embedded_pe", "Installer embeds Windows programs", "document", "medium", "T1218.007", "The Binary table holds executable files that custom actions can run.", exeBins.slice(0, 6).map(function (x) { return x.dec.slice(7) + " (" + x.e.size + " bytes)"; }), exeBins.length));
  }

  /* ---------- JAR and APK content ---------- */
  var JAVA_GROUPS = [
    { id: "jar_exec", t: "Java code that starts operating-system commands", sev: "medium", a: "T1059", w: "The classes reference Runtime.exec or ProcessBuilder, which run commands.", all: [[/java\/lang\/Runtime/, /java\/lang\/ProcessBuilder/], [/exec|start/]] , any: [/java\/lang\/Runtime[\s\S]{0,4000}?exec|java\/lang\/ProcessBuilder/] },
    { id: "jar_classloader", t: "Java code that loads classes from data or the network", sev: "medium", a: "T1620", w: "URLClassLoader and defineClass load new code at run time, which is how loaders hide the real payload.", any: [/java\/net\/URLClassLoader|defineClass|java\/lang\/invoke\/MethodHandles\$Lookup[\s\S]{0,600}defineClass/] },
    { id: "jar_net_load", t: "Java code downloads and loads code", sev: "high", a: "T1105", w: "The same package opens URLs and loads classes dynamically: the usual shape of a Java downloader.", need: ["jar_classloader", /java\/net\/(?:URL|HttpURLConnection)/] },
    { id: "jar_crypto_b64", t: "Java code decrypts or decodes embedded data", sev: "low", a: "T1140", w: "javax.crypto together with Base64 decoding often protects an embedded payload.", any: [/javax\/crypto\/Cipher[\s\S]{0,2000}?java\/util\/Base64|java\/util\/Base64[\s\S]{0,2000}?javax\/crypto\/Cipher/] },
    { id: "jar_robot", t: "Java code can control the mouse and keyboard or grab the screen", sev: "medium", a: "T1113", w: "java.awt.Robot can take screenshots and send keystrokes.", any: [/java\/awt\/Robot/] },
    { id: "jar_deser", t: "Java code reads serialized objects", sev: "low", a: "T1203", w: "ObjectInputStream is behind many deserialization exploits. Common in legitimate code.", any: [/java\/io\/ObjectInputStream/] }
  ];
  var APK_PERMS = { sms: /android\.permission\.(?:SEND_SMS|READ_SMS|RECEIVE_SMS)/, acc: /android\.permission\.BIND_ACCESSIBILITY_SERVICE/, overlay: /android\.permission\.SYSTEM_ALERT_WINDOW/, install: /android\.permission\.REQUEST_INSTALL_PACKAGES/, admin: /android\.permission\.BIND_DEVICE_ADMIN/, contacts: /android\.permission\.READ_CONTACTS/, mic: /android\.permission\.RECORD_AUDIO/, calls: /android\.permission\.READ_CALL_LOG/, notif: /android\.permission\.BIND_NOTIFICATION_LISTENER_SERVICE/ };
  function jarAnalysis(u8, res, cfg, z, kind) {
    var F = H.F, jobs = [], blob = "", classes = z.entries.filter(function (e) { return /\.class$/i.test(e.name) && e.usize <= 2e6 && !e.encrypted; });
    if (kind === "jar") {
      var mf = z.entries.filter(function (e) { return /^META-INF\/MANIFEST\.MF$/i.test(e.name); })[0];
      if (mf) jobs.push(H.zipRead(u8, mf, 100000).then(function (b) {
        if (!b) return; var t = H.utf8(b), main = (/^Main-Class:\s*(\S+)/mi.exec(t) || [])[1], agent = (/^(?:Premain|Agent)-Class:\s*(\S+)/mi.exec(t) || [])[1];
        res.details.jar = { main: main || "", agent: agent || "", classes: classes.length };
        if (agent) res.findings.push(F("jar_agent", "Java agent manifest", "document", "low", "T1055", "Premain-Class or Agent-Class lets the package attach to other Java programs. It is normal for profilers and some Minecraft tools, and also used for injection.", [agent]));
      }));
      var short = classes.filter(function (e) { var b = e.name.replace(/\.class$/, "").split("/").pop(); return b.length <= 2; }).length;
      if (classes.length >= 20 && short / classes.length > 0.6) res.findings.push(F("jar_obfuscated_names", "Class names look machine-shortened", "packing", "low", "T1027.002", short + " of " + classes.length + " classes have one- or two-letter names. ProGuard-style renaming hides intent. Commercial software does this too.", []));
    }
    classes.slice(0, 160).forEach(function (e) { jobs.push(H.zipRead(u8, e, 2e6).then(function (b) { if (b) blob += textOf(b.subarray(0, Math.min(b.length, 400000))) + "\n"; })); });
    if (kind === "apk") z.entries.filter(function (e) { return /^AndroidManifest\.xml$/.test(e.name); }).forEach(function (e) { jobs.push(H.zipRead(u8, e, 2e6).then(function (b) { if (b) { blob += textOf(b).replace(/\0/g, "") + "\n"; var seen = {}; Object.keys(APK_PERMS).forEach(function (k) { if (APK_PERMS[k].test(textOf(b).replace(/\0/g, ""))) seen[k] = 1; }); res.details.apk = { permissions: Object.keys(seen) }; } })); });
    return Promise.all(jobs).then(function () {
      if (kind === "apk" && res.details.apk) {
        var p = res.details.apk.permissions, has = function (k) { return p.indexOf(k) > -1; };
        if (has("sms") && (has("acc") || has("overlay"))) res.findings.push(F("apk_banker_perms", "Android package asks for SMS plus accessibility or overlay permissions", "permissions", "high", "T1417", "SMS access together with accessibility services or screen overlays is the permission set of banking trojans.", p));
        else if (has("acc") || has("admin") || (has("overlay") && has("install"))) res.findings.push(F("apk_risky_perms", "Android package asks for powerful permissions", "permissions", "medium", "T1626", "Accessibility, device-admin and install-packages permissions give an app broad control. Legitimate apps use them too.", p));
      }
      var hit = {}; JAVA_GROUPS.forEach(function (g) {
        if (g.any && g.any.some(function (rx) { return rx.test(blob); })) hit[g.id] = g;
      });
      if (hit.jar_classloader && /java\/net\/(?:URL|HttpURLConnection)/.test(blob)) hit.jar_net_load = JAVA_GROUPS.filter(function (g) { return g.id === "jar_net_load"; })[0];
      Object.keys(hit).forEach(function (k) { var g = hit[k]; res.findings.push(F(g.id, g.t, "imports", g.sev, g.a, g.w, [])); });
      if (/powershell|cmd\.exe|\/bin\/(?:ba)?sh/i.test(blob)) { var m = /powershell[^\0]{0,120}|cmd\.exe[^\0]{0,120}|\/bin\/(?:ba)?sh[^\0]{0,80}/i.exec(blob); res.findings.push(F("jar_shell_strings", "Java classes contain shell command strings", "script", "medium", "T1059", "Embedded strings name a shell, so the program probably starts external commands.", [m ? m[0].replace(/[^\x20-\x7e]/g, "").slice(0, 120) : ""])); }
    });
  }

  /* ---------- .NET metadata ---------- */
  var OBF = [[/ConfusedByAttribute|ConfuserEx/i, "ConfuserEx"], [/SmartAssembly|\bPoweredByAttribute\b/i, "SmartAssembly"], [/Dotfuscator/i, "Dotfuscator"], [/Eazfuscator|EazFuscator/i, "Eazfuscator"], [/\.NET Reactor|NETReactor|DotNetReactor/i, ".NET Reactor"], [/Babel(?:Obfuscator|Attribute)/i, "Babel"], [/Agile\.NET|CliSecure/i, "Agile.NET"], [/obfuscated\s+with|ObfuscatedByAttribute|ObfuscationAttribute/i, "an obfuscator marker"], [/Crypto ?Obfuscator/i, "CryptoObfuscator"], [/Xenocode/i, "Xenocode"]];
  function rvaOff(pe, rva) { for (var i = 0; i < pe.sections.length; i++) { var s = pe.sections[i], span = Math.max(s.vsize, s.rawSize); if (rva >= s.vaddr && rva < s.vaddr + span) return rva - s.vaddr + s.rawPtr; } return -1; }
  function dotnetAnalysis(u8, res, cfg) {
    var pe = res.details.pe; if (!pe || !pe.ok || !pe.dotnet || !pe.clrRva) return; var F = H.F, d = dv(u8), co = rvaOff(pe, pe.clrRva); if (co < 0 || co + 24 > u8.length) return;
    var mo = rvaOff(pe, d.getUint32(co + 8, true)), msz = d.getUint32(co + 12, true); if (mo < 0 || mo + 20 > u8.length || d.getUint32(mo, true) !== 0x424A5342) return;
    var vl = d.getUint32(mo + 12, true), ver = textOf(u8.subarray(mo + 16, mo + 16 + Math.min(vl, 64))).replace(/\0.*$/, ""), ns = d.getUint16(mo + 18 + vl, true), p = mo + 20 + vl, streams = {};
    for (var i = 0; i < ns && i < 12 && p + 8 < u8.length; i++) { var so = d.getUint32(p, true), ss = d.getUint32(p + 4, true), q = p + 8, nm = ""; while (q < u8.length && u8[q] !== 0 && nm.length < 32) nm += String.fromCharCode(u8[q++]); streams[nm] = { off: mo + so, size: ss }; p = q + (4 - ((q - (p + 8)) % 4)); }
    var info = { runtime: ver, streams: Object.keys(streams), obfuscator: [], names: 0 }; res.details.dotnet = info;
    var S = streams["#Strings"]; var str = ""; if (S && S.off + S.size <= u8.length && S.size < 40e6) str = textOf(u8.subarray(S.off, S.off + S.size)).replace(/\0+/g, "\n");
    var names = str.split("\n").filter(Boolean); info.names = names.length;
    OBF.forEach(function (o) { if (o[0].test(str)) info.obfuscator.push(o[1]); });
    var bad = names.filter(function (x) { return /[^\x20-\x7e]/.test(x); }).length;
    var G = streams["#GUID"]; if (G && G.size >= 16 && G.off + 16 <= u8.length) info.mvid = guidStr(u8.subarray(G.off, G.off + 16));
    if (info.obfuscator.length || (names.length > 40 && bad / names.length > 0.35)) res.findings.push(F("dotnet_obfuscated", ".NET program is obfuscated", "packing", "medium", "T1027.002", info.obfuscator.length ? "The metadata names the obfuscator " + info.obfuscator.join(", ") + "." : "More than a third of the type and method names are unreadable characters.", [info.obfuscator.join(", ") || (bad + " of " + names.length + " names unreadable")]));
    var hasLoad = /\bAssembly\b/.test(str) && /\b(?:Load|LoadFrom|LoadModule)\b/.test(str), hasB64 = /FromBase64String|GZipStream|DeflateStream|CryptoStream|RijndaelManaged|AesCryptoServiceProvider/.test(str), hasRes = /GetManifestResourceStream|GetManifestResourceNames/.test(str);
    if (hasLoad && (hasB64 || hasRes)) res.findings.push(F("dotnet_loader", ".NET program decodes data and loads it as code", "imports", "high", "T1620", "The metadata names Assembly.Load together with decoding, decompression or embedded resources: the typical shape of a loader that unpacks its real payload in memory.", ["Assembly.Load" + (hasRes ? " + embedded resources" : "") + (hasB64 ? " + decode/decrypt" : "")]));
    var inj = ["VirtualAlloc", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtUnmapViewOfSection", "SetThreadContext", "ResumeThread", "QueueUserAPC", "NtWriteVirtualMemory"].filter(function (a) { return str.indexOf(a) > -1; });
    if (inj.length >= 3) res.findings.push(F("dotnet_pinvoke_injection", ".NET program imports process-injection functions", "imports", "high", "T1055", "Several memory and thread APIs are declared for P/Invoke, which .NET injectors use to run code in other processes.", inj));
    if (/Environment\b/.test(str) && /\b(?:Get)?(?:ProcessById|Processes)\b/.test(str) && /\bKeyboard|SetWindowsHookEx|GetAsyncKeyState\b/.test(str)) res.findings.push(F("dotnet_keylogger", ".NET program has keyboard-hook functions", "imports", "medium", "T1056.001", "Keyboard hooking APIs appear in the metadata.", []));
  }

  /* ---------- HTA and HTML smuggling live in rules; archives below ---------- */
  function archiveChecks(u8, res, cfg, z) {
    var F = H.F, ents = z.entries; if (ents.length > 10000) res.findings.push(F("zip_many_entries", "Archive with a very large number of entries", "archive", "low", "T1499", ents.length + " entries. Only the first 20,000 are read. Huge archives can slow scanners.", []));
    var rng = ents.filter(function (e) { return e.lho != null; }).map(function (e) { return [e.lho, e.lho + 30 + e.csize]; }).sort(function (a, b) { return a[0] - b[0]; }), over = 0;
    for (var i = 1; i < rng.length; i++) if (rng[i][0] < rng[i - 1][1] - 0) over++;
    if (over > 0) res.findings.push(F("zip_overlap", "Archive entries overlap each other", "archive", "high", "T1499", over + " entries share bytes with another entry. Overlapping entries are how tiny zip bombs reuse data to expand to enormous size, and they are never produced by normal zip tools.", []));
    var tu = 0, tc = 0; ents.forEach(function (e) { tu += e.usize; tc += e.csize; }); res.details.zipTotals = { unpacked: tu, packed: tc };
    if (tu > 2e9 || (tu > 2e8 && tc > 0 && tu / tc > 300)) res.findings.push(F("zip_big_expansion", "Archive expands to a very large size", "archive", "medium", "T1499", "The entries add up to " + Math.round(tu / 1e6) + " MB from " + Math.round(tc / 1e6) + " MB packed. Argos did not unpack it.", []));
    /* nested archives (read at most 3 levels, 60 MB in total) */
    var budget = { bytes: 60e6, files: 200 }, found = [], maxDepth = 0;
    function dive(buf, zz, prefix, depth) {
      if (depth > 3) return Promise.resolve(); maxDepth = Math.max(maxDepth, depth); var jobs = [];
      zz.entries.forEach(function (e) {
        if (budget.files <= 0 || e.encrypted || !/\.(?:zip|jar|apk|docx|xlsx|pptx|docm|xlsm|odt)$/i.test(e.name) || e.usize > 25e6 || budget.bytes < e.usize) return;
        budget.files--; budget.bytes -= e.usize;
        jobs.push(H.zipRead(buf, e, 25e6).then(function (b) {
          if (!b || b.length < 30 || b[0] !== 0x50 || b[1] !== 0x4b) return; var inner = H.parseZip(b); if (!inner.ok) return;
          found.push({ path: prefix + e.name, depth: depth, count: inner.entries.length });
          inner.entries.forEach(function (ie) { if (/\/$/.test(ie.name)) return; var de = H.dangerousExt(ie.name, cfg); if (de.dangerous) found.push({ path: prefix + e.name + "!/" + ie.name, depth: depth + 1, danger: de.desc }); });
          return dive(b, inner, prefix + e.name + "!/", depth + 1);
        }));
      });
      return Promise.all(jobs);
    }
    return dive(u8, z, "", 1).then(function () {
      var nested = found.filter(function (f) { return !f.danger; }), dang = found.filter(function (f) { return f.danger; });
      if (nested.length) { res.details.nested = found.slice(0, 60); res.findings.push(F("archive_nested", "Archives inside archives", "archive", maxDepth >= 3 ? "medium" : "low", "T1027.013", "Nested archives (" + nested.length + ", up to " + maxDepth + " deep). Layering is used to hide a payload from scanners that only open the first level.", nested.slice(0, 5).map(function (f) { return f.path; }), nested.length)); }
      if (dang.length) res.findings.push(F("archive_nested_dangerous", "Executable or script files inside a nested archive", "archive", "medium", "T1204.002", "A program or script is hidden one or more archives deep.", dang.slice(0, 6).map(function (f) { return f.path + " (" + f.danger + ")"; }), dang.length));
    });
  }

  function install(AN) {
    H = AN.h;
    AN.use({
      lnk: function (u8, res, cfg) { lnkAnalysis(u8, res, cfg); },
      archive: function (u8, res, cfg) { if (res.type.type === "iso") isoAnalysis(u8, res, cfg); },
      onenote: oneAnalysis,
      ole: function (u8, res, cfg) { msiAnalysis(u8, res, cfg); },
      pe: function (u8, res, cfg) { dotnetAnalysis(u8, res, cfg); },
      zip: function (u8, res, cfg) { var z = H.parseZip(u8); if (!z.ok) return; var kind = res.details.zip && res.details.zip.kind; var jobs = []; if (kind === "jar" || kind === "apk") jobs.push(jarAnalysis(u8, res, cfg, z, kind)); jobs.push(archiveChecks(u8, res, cfg, z)); return Promise.all(jobs); }
    });
  }
  return { install: install, parseLNK: parseLNK, msiName: msiName, ONE_SIG: ONE_SIG, guidStr: guidStr };
});
