/* Argos Sentinel: Investigate, second layer. Everything runs in the browser; nothing you paste or drop is uploaded,
   except the optional open-source package check, which asks first and then sends only package names and versions to OSV.dev.
   Adds:
   1. Email: phishing triage of a raw message (.eml) or its headers.
   2. Bulk: many indicators at once, one table, CSV and STIX export.
   3. Exposure: a software list, SBOM or package file checked against CISA's exploited list and EPSS.
   4. Draft YARA and Sigma rules from any file or script analysis.
   5. Disassembly of the entry point of Windows and Linux programs (Capstone, loaded only when asked for).
   6. Cases: save lookups and analyses with notes, a timeline and a report safe to share (indicators defanged).
   7. Verdict line, pivot map, own-honeypot sightings and an ATT&CK Navigator layer for lookups and analyses. */
(function () {
  "use strict";
  if (window.__invPlus) return; window.__invPlus = 1;
  var $ = function (i) { return document.getElementById(i); };
  var INIT_HASH = location.hash;   /* read before the page's own tab code rewrites it */
  var E = function (s) { return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]; }); };
  function jget(u) { return fetch(u).then(function (r) { if (!r.ok) throw new Error(u + " " + r.status); return r.json(); }); }
  function once(f) { var p = null; return function () { return p || (p = f().catch(function (e) { p = null; throw e; })); }; }
  function ls(k, d) { try { var v = localStorage.getItem(k); return v ? JSON.parse(v) : d; } catch (e) { return d; } }
  function lsw(k, v) { try { localStorage.setItem(k, JSON.stringify(v)); } catch (e) {} }
  function dl(name, text, type) { var b = new Blob([text], { type: (type || "text/plain") + ";charset=utf-8" }), u = URL.createObjectURL(b), a = document.createElement("a"); a.href = u; a.download = name; document.body.appendChild(a); a.click(); a.remove(); setTimeout(function () { URL.revokeObjectURL(u); }, 2000); }
  function today() { return new Date().toISOString().slice(0, 10); }
  function uuid() { if (window.crypto && crypto.randomUUID) return crypto.randomUUID(); return "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx".replace(/[xy]/g, function (c) { var r = Math.random() * 16 | 0; return (c === "x" ? r : (r & 3 | 8)).toString(16); }); }
  async function sha256Hex(buf) { var h = await crypto.subtle.digest("SHA-256", buf); return Array.from(new Uint8Array(h)).map(function (b) { return b.toString(16).padStart(2, "0"); }).join(""); }

  /* ---------- shared data ---------- */
  function fnv(s) { var b = new TextEncoder().encode(s), h = 0x811C9DC5; for (var i = 0; i < b.length; i++) { h ^= b[i]; h = Math.imul(h, 0x01000193) >>> 0; } return h >>> 0; }
  function shard(v) { return ("0" + (fnv(v) & 255).toString(16)).slice(-2); }
  var SH = {};
  function shardGet(k) { return SH[k] || (SH[k] = jget("data/ioc_tags/" + k + ".json").catch(function () { return {}; })); }
  var corro = once(function () { return jget("ioc_index.json").then(function (j) { var m = {}; (j.corroborated || []).forEach(function (r) { m[String(r[0]).toLowerCase()] = r[1] || []; }); return m; }).catch(function () { return {}; }); });
  var kev = once(function () { return jget("kev.json").then(function (j) { var m = {}; (j.vulnerabilities || []).forEach(function (v) { m[v.cveID.toUpperCase()] = v; }); return m; }).catch(function () { return {}; }); });
  var epss = once(function () { return jget("epss.json").then(function (j) { return j.scores || {}; }).catch(function () { return {}; }); });
  var hp = once(function () { return jget("honeypot.json").then(function (j) {
    var S = { hashes: {}, tls: {}, ua: {}, cmds: [], built: j.built, through: "" };
    (j.sensors || []).forEach(function (s) { var n = s.novel || {}; S.through = s.data_through || S.through;
      (n.artifact_hashes || []).forEach(function (h) { S.hashes[String(h).toLowerCase()] = s.sensor || "sensor"; });
      (n.tls_fingerprints || []).forEach(function (h) { S.tls[String(h).toLowerCase()] = 1; });
      (n.user_agents || []).forEach(function (h) { S.ua[String(h).toLowerCase()] = 1; });
      (n.commands || []).forEach(function (c) { S.cmds.push(String(c)); }); });
    return S; }).catch(function () { return null; }); });
  var cat = once(function () { return jget("site_search.json").then(function (j) { return j.rows || []; }).catch(function () { return []; }); });
  var tagIdx = once(function () { return jget("data/ioc_tag_index.json").catch(function () { return { actors: {}, families: {}, gid: {} }; }); });

  var A = function () { return window.ArgosAnalyze || {}; };
  function refang(s) { return String(s).trim().replace(/hxxp/ig, "http").replace(/\[\.\]|\(\.\)|\{\.\}|\[dot\]/ig, ".").replace(/\[:\]/g, ":").replace(/\[at\]|\[@\]/ig, "@"); }
  function defang(s) { s = String(s); return s.replace(/^http/i, "hxxp").replace(/\.(?=[^.]*$)/, "[.]").replace(/(\d+)\.(\d+)\.(\d+)\[\.\](\d+)/, "$1.$2.$3[.]$4"); }
  function itype(q) {
    if (/^cve-\d{4}-\d{4,}$/i.test(q)) return "cve";
    if (/^[0-9a-f]{64}$/i.test(q)) return "sha256"; if (/^[0-9a-f]{40}$/i.test(q)) return "sha1"; if (/^[0-9a-f]{32}$/i.test(q)) return "md5";
    if (/^t\d{2}[a-z0-9]{8,}_[0-9a-f]{12}_[0-9a-f]{12}$/i.test(q)) return "ja4";
    if (/^https?:\/\//i.test(q)) return "url"; if (/^[^@\s]+@[^@\s]+\.[a-z]{2,}$/i.test(q)) return "email";
    if (/^(\d{1,3}\.){3}\d{1,3}(:\d+)?$/.test(q) || (q.indexOf(":") > -1 && /^[0-9a-f:]+$/i.test(q))) return "ip";
    if (/^[a-z0-9-]+(\.[a-z0-9-]+)+\.?$/i.test(q)) return "domain"; return "other";
  }
  function isPrivate(ip) { return /^(10\.|127\.|0\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)/.test(ip) || /^(::1|fe80:|fc|fd)/i.test(ip); }

  /* one indicator through every local source: tagged indicators, corroborated lists, KEV, our honeypot, Argos stories */
  async function check(raw) {
    var q = refang(raw), t = itype(q), k = (t === "url" || t === "email" || t === "domain" || /sha|md5/.test(t)) ? q.toLowerCase() : q;
    if (t === "ip") k = k.replace(/:\d+$/, "");
    var r = { raw: raw, q: k, type: t, tag: null, lists: [], kev: null, hp: "", stories: [] };
    if (t === "cve") { var K = await kev(); r.kev = K[k.toUpperCase()] || null; var ep = (await epss())[k.toUpperCase()]; r.epss = ep ? ep.epss : null; }
    else if (t !== "other") {
      var rows = await shardGet(shard(k)); r.tag = rows[k] || null;
      var C = await corro(); r.lists = C[k] || [];
    }
    var H = await hp();
    if (H) {
      if (/sha256|sha1|md5/.test(t) && H.hashes[k]) r.hp = "Captured by our honeypot as a dropped file";
      else if (t === "ja4" && H.tls[k]) r.hp = "TLS fingerprint seen by our honeypot";
      else if (t === "other" && H.ua[k]) r.hp = "User agent seen by our honeypot";
      else if (t === "other" && k.length >= 8 && H.cmds.some(function (c) { return c.indexOf(raw.trim()) > -1; })) r.hp = "Command seen on our honeypot";
    }
    var rowsC = await cat(); var kl = k.toLowerCase();
    rowsC.forEach(function (x) { if (x[0] === "Indicator in a story" && String(x[1]).toLowerCase() === kl) r.stories.push([String(x[2]).split(" · ").slice(1).join(" · ") || x[2], x[3]]); });
    r.verdict = verdictOf(r); return r;
  }
  function verdictOf(r) {
    var n = new Set(r.lists).size + (r.tag ? Math.max(1, +r.tag.n || 1) : 0), why = [];
    if (r.type === "cve") {
      if (r.kev) return { level: "high", label: "Exploited in the wild", why: ["on CISA's Known Exploited Vulnerabilities list, added " + r.kev.dateAdded + ", federal fix date " + r.kev.dueDate].concat(r.kev.knownRansomwareCampaignUse === "Known" ? ["used in ransomware campaigns"] : []),
        act: "Patch by " + r.kev.dueDate + " at the latest. Check where you run " + r.kev.vendorProject + " " + r.kev.product + " in the Exposure tab." };
      return { level: r.epss != null && r.epss >= 0.1 ? "suspicious" : "none", label: r.epss != null && r.epss >= 0.1 ? "Not yet on CISA's list, but likely to be exploited" : "Not on CISA's exploited list", why: r.epss != null ? ["EPSS " + (r.epss * 100).toFixed(1) + "% chance of exploitation in the next 30 days"] : [], act: "Patch on your normal cycle unless the product is internet-facing." };
    }
    var cfn = parseInt(r.tag && r.tag.cf, 10), cfs = r.tag ? (isNaN(cfn) ? String(r.tag.cf || "unknown") + " confidence" : "confidence " + cfn + "/100") : "";
    if (r.tag) why.push("tagged in ARGOS-Data" + (r.tag.a ? " to " + String(r.tag.a).split(";")[0] : r.tag.f ? " as " + String(r.tag.f).split(";")[0] : "") + " (" + cfs + ")");
    if (r.lists.length) why.push("listed by " + r.lists.length + " corroborating feed" + (r.lists.length > 1 ? "s" : ""));
    if (r.hp) why.push(r.hp.toLowerCase());
    if (r.stories.length) why.push("named in " + r.stories.length + " Argos stor" + (r.stories.length > 1 ? "ies" : "y"));
    if (r.type === "ip" && isPrivate(r.q)) return { level: "none", label: "Private or reserved address", why: ["not routable on the internet"], act: "No external threat data applies; investigate the internal host instead." };
    var bad = (r.tag && (/high/i.test(r.tag.cf || "") || (cfn >= 70 && (r.tag.a || r.tag.f)))) || n >= 2 || r.hp || (r.tag && r.lists.length);
    var sus = r.tag || r.lists.length || r.stories.length;
    var act = /sha|md5/.test(r.type) ? "Block the hash in your endpoint protection and search endpoints for it."
      : r.type === "ip" ? "Block at the firewall and search firewall, proxy and VPN logs for the last 30 days."
      : r.type === "domain" || r.type === "url" ? "Block in DNS filtering and the web proxy, and search DNS and proxy logs for the last 30 days."
      : r.type === "email" ? "Block the sender and search mail logs for messages from it." : "Search your logs for it.";
    if (bad) return { level: "high", label: "Malicious", why: why, act: act };
    if (sus) return { level: "suspicious", label: "Suspicious", why: why, act: "Treat as a lead: " + act.charAt(0).toLowerCase() + act.slice(1) };
    return { level: "none", label: "Unknown", why: ["not in any list Argos holds; absence is weak evidence"], act: "No action from Argos data alone. Judge it on context." };
  }
  function verdictCard(v, extra) {
    return '<div class="an-v ' + E(v.level === "high" ? "high" : v.level === "suspicious" ? "suspicious" : "none") + ' ip-verdict" role="status"><b>' + E(v.label) + '</b><span>' + (v.why.length ? E(v.why.join("; ")) + ". " : "") + '</span><div class="ip-act"><b>What to do:</b> ' + E(v.act) + '</div>' + (extra || "") + '</div>';
  }

  /* ---------- styles ---------- */
  var css = document.createElement("style"); css.id = "inv-plus";
  css.textContent = [
    ".ip-verdict .ip-act{margin-top:8px;font-size:14px;line-height:1.5}.ip-verdict .ip-act b{font-size:inherit;display:inline}",
    ".ip-tools{display:flex;flex-wrap:wrap;gap:8px;margin:10px 0;align-items:center}.ip-tools .an-btn,.ip-case .an-btn{min-height:0}",
    "#ip-bk-def{width:16px;height:16px;margin:0 6px 0 0;vertical-align:-3px;accent-color:#7AA7E0}#pn-bulk label.an-s{display:inline-flex;align-items:center;margin-left:12px}",
    ".ip-tbl{width:100%;border-collapse:collapse;font-size:14px}.ip-tbl th{text-align:left;font-weight:700;font-size:12px;letter-spacing:.06em;text-transform:uppercase;color:var(--a-ink-3,#8F8F97);padding:0 10px 8px 0;border-bottom:1px solid rgba(255,255,255,.16)}",
    ".ip-tbl td{padding:9px 10px 9px 0;border-bottom:1px solid rgba(255,255,255,.08);vertical-align:top;line-height:1.45}.ip-tbl code{font:12.5px var(--a-mono,monospace);overflow-wrap:anywhere}",
    ".ip-lv{display:inline-block;padding:1px 8px;border-radius:4px;font-size:12px;font-weight:700;border:1px solid rgba(255,255,255,.25);white-space:nowrap}.ip-lv.high{color:#FF9A90;border-color:rgba(255,138,128,.7)}.ip-lv.suspicious{color:#FFD27A;border-color:rgba(255,210,122,.6)}.ip-lv.none{color:var(--a-ink-2,#BABAC0)}",
    ".ip-wrap{overflow-x:auto}.ip-sig{list-style:none;margin:0;padding:0}.ip-sig li{padding:7px 0;border-bottom:1px solid rgba(255,255,255,.07);line-height:1.45}",
    ".ip-sig .s-bad{color:#FF9A90;font-weight:700}.ip-sig .s-warn{color:#FFD27A;font-weight:700}.ip-sig .s-ok{color:var(--a-ink-2,#BABAC0);font-weight:700}",
    ".ip-pre{white-space:pre;overflow:auto;max-height:420px;padding:12px;border-radius:10px;background:rgba(255,255,255,.04);border:1px solid rgba(255,255,255,.1);font:12.5px/1.5 var(--a-mono,monospace)}",
    ".ip-graph{width:100%;max-width:760px;height:auto;display:block}.ip-graph text{font:12px var(--a-sans,system-ui);fill:#e9edf3}.ip-graph a:hover text{fill:#9FC0EA}",
    ".ip-case{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-top:10px}.ip-case select,.ip-case input{min-width:180px}",
    ".ip-cases li{padding:12px 0;border-bottom:1px solid rgba(255,255,255,.08);list-style:none}.ip-cases ul{margin:0;padding:0}.ip-tl{margin:8px 0 0;padding:0 0 0 14px;border-left:2px solid rgba(255,255,255,.14)}.ip-tl div{padding:3px 0;font-size:13.5px}",
    ".ip-dis{width:auto!important;border-collapse:collapse}.ip-dis tr:hover td{background:none}.ip-dis td{font:12.5px/1.45 var(--a-mono,monospace);padding:1px 14px 1px 0;border:0;white-space:pre}.ip-dis .ad{color:var(--a-ink-3,#8F8F97)}.ip-dis .by{color:#6f7480}.ip-dis .mn{color:#9FC0EA}.ip-dis .cl{color:#FFD27A}",
    ".ip-mut{color:var(--a-ink-3,#8F8F97);font-size:13px}"
  ].join("");
  document.head.appendChild(css);

  /* ---------- new tabs ---------- */
  var TABS = [["email", "Email"], ["bulk", "Bulk lookup"], ["exp", "Exposure"], ["cases", "Cases"]];
  var PANELS = {
    email: '<p class="an-s">Triage a suspicious email. Drop the saved message (.eml, from "Save as" or "Download message" in most mail apps) or paste its full source or just the headers. Argos reads the authentication results, the relay path, the sender and every link and attachment. Nothing leaves this browser.</p>' +
      '<div class="an-drop" id="ip-em-drop" tabindex="0" role="button"><b>Drop an .eml file here or click to choose</b><div class="an-s">Outlook .msg files: open the message and use Save as, then choose .eml if offered, or paste the headers below.</div><input type="file" id="ip-em-file" accept=".eml,message/rfc822,.txt" hidden></div>' +
      '<textarea class="an-ta" id="ip-em-txt" style="min-height:140px;margin-top:12px" spellcheck="false" placeholder="Or paste the full message source or the headers here" aria-label="Email source or headers"></textarea><div class="an-row"><button class="an-btn" id="ip-em-go" type="button">Analyze email</button></div><div id="ip-em-out"></div>',
    bulk: '<p class="an-s">Paste up to 500 indicators from an alert, ticket or report: IPs, domains, URLs, hashes, CVEs, email addresses or TLS fingerprints, one per line or mixed in text. Defanged forms (hxxp, [.]) are fine. Each one is checked against the tagged indicators, the corroborating feeds, CISA\'s exploited list, our honeypot and Argos stories.</p>' +
      '<textarea class="an-ta" id="ip-bk-txt" style="min-height:160px" spellcheck="false" placeholder="One indicator per line, or paste a whole alert and Argos will pull them out" aria-label="Indicators"></textarea><div class="an-row"><button class="an-btn" id="ip-bk-go" type="button">Look them all up</button><label class="an-s"><input type="checkbox" id="ip-bk-def" checked> Defang indicators in exports</label></div><div id="ip-bk-out"></div>',
    exp: '<p class="an-s">Check what you run against vulnerabilities that are being exploited. Paste or drop a software list (one product per line, CSV, or CPE names), an SBOM (CycloneDX or SPDX JSON), or a package file (package.json, package-lock.json, requirements.txt). Products are matched to CISA\'s Known Exploited Vulnerabilities list, then ranked like the Daily brief\'s Patch first list. Nothing is uploaded.</p>' +
      '<div class="an-drop" id="ip-ex-drop" tabindex="0" role="button"><b>Drop an inventory, SBOM or package file</b><div class="an-s">.txt, .csv, .json or requirements.txt</div><input type="file" id="ip-ex-file" hidden></div>' +
      '<textarea class="an-ta" id="ip-ex-txt" style="min-height:140px;margin-top:12px" spellcheck="false" placeholder="Microsoft Exchange Server 2019&#10;Fortinet FortiOS 7.2.4&#10;Ivanti Connect Secure&#10;cpe:2.3:a:apache:tomcat:9.0.80:*:*:*:*:*:*:*" aria-label="Software list"></textarea><div class="an-row"><button class="an-btn" id="ip-ex-go" type="button">Check exposure</button></div><div id="ip-ex-out"></div>',
    cases: '<p class="an-s">Cases keep the lookups and analyses that belong together, with your notes and a timeline, in this browser only. They are the same cases as the Data Lab\'s "My cases". The report export defangs every indicator so it is safe to paste into a ticket or an email.</p><div class="ip-case"><input class="an-in" id="ip-cs-name" placeholder="New case name" maxlength="60" aria-label="New case name"><button class="an-btn" id="ip-cs-new" type="button">Create case</button><label class="an-btn g" style="cursor:pointer">Import<input type="file" id="ip-cs-imp" accept=".json,application/json" hidden></label></div><div id="ip-cs-out" class="ip-cases"></div>'
  };
  function addTabs() {
    var bar = document.querySelector(".an-tabs"); if (!bar || $("tb-email")) return;
    var anchor = $("pn-cmp");
    TABS.forEach(function (t) {
      var b = document.createElement("button"); b.setAttribute("role", "tab"); b.id = "tb-" + t[0]; b.setAttribute("aria-selected", "false"); b.setAttribute("aria-controls", "pn-" + t[0]); b.tabIndex = -1; b.dataset.t = t[0]; b.textContent = t[1];
      bar.appendChild(b);
      var s = document.createElement("section"); s.id = "pn-" + t[0]; s.setAttribute("role", "tabpanel"); s.setAttribute("aria-labelledby", "tb-" + t[0]); s.hidden = true; s.innerHTML = PANELS[t[0]];
      anchor.parentNode.insertBefore(s, anchor.nextSibling); anchor = s;
    });
  }
  function showTab(t) {
    var all = [].map.call(document.querySelectorAll(".an-tabs button[data-t]"), function (b) { return b.dataset.t; });
    all.forEach(function (k) { var b = $("tb-" + k), p = $("pn-" + k); if (!b || !p) return; p.hidden = k !== t; b.setAttribute("aria-selected", String(k === t)); b.tabIndex = k === t ? 0 : -1; });
    try { history.replaceState(null, "", "#t=" + t); } catch (e) {}
    if (t === "cases") renderCases();
  }
  window.ArgosInvTab = showTab;

  /* ---------- 1. email triage ---------- */
  function unfold(h) { return h.replace(/\r\n/g, "\n").replace(/\n[ \t]+/g, " "); }
  function parseHeaders(block) { var H = []; unfold(block).split("\n").forEach(function (l) { var m = l.match(/^([!-9;-~]+):\s?(.*)$/); if (m) H.push([m[1], m[2]]); }); return H; }
  function hget(H, n) { n = n.toLowerCase(); for (var i = 0; i < H.length; i++) if (H[i][0].toLowerCase() === n) return H[i][1]; return ""; }
  function hall(H, n) { n = n.toLowerCase(); return H.filter(function (x) { return x[0].toLowerCase() === n; }).map(function (x) { return x[1]; }); }
  function decWord(s) { return String(s).replace(/=\?([^?]+)\?([bqBQ])\?([^?]*)\?=/g, function (_, cs, enc, txt) { try { var bytes; if (enc.toUpperCase() === "B") { var b = atob(txt); bytes = Uint8Array.from(b, function (c) { return c.charCodeAt(0); }); } else { var t2 = txt.replace(/_/g, " ").replace(/=([0-9A-F]{2})/gi, function (_, h) { return String.fromCharCode(parseInt(h, 16)); }); bytes = Uint8Array.from(t2, function (c) { return c.charCodeAt(0); }); } return new TextDecoder(cs.toLowerCase() === "utf8" ? "utf-8" : cs).decode(bytes); } catch (e) { return txt; } }); }
  function qp(s) { return s.replace(/=\r?\n/g, "").replace(/=([0-9A-F]{2})/gi, function (_, h) { return String.fromCharCode(parseInt(h, 16)); }); }
  function b64bytes(s) { try { var b = atob(s.replace(/\s+/g, "")); return Uint8Array.from(b, function (c) { return c.charCodeAt(0); }); } catch (e) { return new Uint8Array(0); } }
  function param(v, name) { var m = String(v).match(new RegExp(name + '\\s*=\\s*"?([^";]+)"?', "i")); return m ? m[1].trim() : ""; }
  function parseMime(raw, depth) {
    depth = depth || 0; var parts = [], i = raw.search(/\r?\n\r?\n/), head = i < 0 ? raw : raw.slice(0, i), body = i < 0 ? "" : raw.slice(i).replace(/^\r?\n\r?\n/, "");
    var H = parseHeaders(head), ct = hget(H, "content-type") || "text/plain", te = (hget(H, "content-transfer-encoding") || "").toLowerCase(), disp = hget(H, "content-disposition");
    var b = param(ct, "boundary");
    if (/^multipart\//i.test(ct) && b && depth < 6) {
      body.split(new RegExp("--" + b.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "(?:--)?\\s*\\r?\\n?")).slice(1).forEach(function (p) { if (p.trim()) parts = parts.concat(parseMime(p, depth + 1)); });
      return depth === 0 ? { H: H, parts: parts } : parts;
    }
    var name = decWord(param(disp, "filename") || param(ct, "name")), bytes = null, text = "";
    if (te === "base64") bytes = b64bytes(body); else if (te === "quoted-printable") text = qp(body); else text = body;
    if (bytes && /^text\//i.test(ct) && !name) { try { text = new TextDecoder(param(ct, "charset") || "utf-8").decode(bytes); } catch (e) { text = new TextDecoder().decode(bytes); } bytes = null; }
    var part = { ct: ct.split(";")[0].trim().toLowerCase(), name: name, text: text, bytes: bytes || (name ? new TextEncoder().encode(text) : null), attach: !!name || /attachment/i.test(disp), H: H };
    if (/^message\/rfc822/i.test(ct) && depth < 6) { var inner = parseMime(text || new TextDecoder().decode(bytes || new Uint8Array(0)), depth + 1); return depth === 0 ? { H: H, parts: [part].concat(inner.parts || inner) } : [part].concat(inner.parts || inner); }
    return depth === 0 ? { H: H, parts: [part] } : [part];
  }
  function unwrap(u) {
    var o = u, m, steps = [];
    for (var n = 0; n < 4; n++) {
      try {
        var x = new URL(u), host = x.hostname.toLowerCase();
        if (/safelinks\.protection\.outlook\.com$/.test(host) && x.searchParams.get("url")) { u = x.searchParams.get("url"); steps.push("Microsoft Safe Links"); continue; }
        if (/urldefense\.(proofpoint\.)?com$/.test(host)) {
          if ((m = u.match(/\/v3\/__(.+?)__;/))) { u = m[1]; steps.push("Proofpoint URL Defense"); continue; }
          if (x.searchParams.get("u")) { u = x.searchParams.get("u").replace(/-/g, "%").replace(/_/g, "/"); try { u = decodeURIComponent(u); } catch (e) {} steps.push("Proofpoint URL Defense"); continue; }
        }
        if (/(^|\.)google\.[a-z.]+$/.test(host) && /^\/url/.test(x.pathname) && (x.searchParams.get("q") || x.searchParams.get("url"))) { u = x.searchParams.get("q") || x.searchParams.get("url"); steps.push("Google redirect"); continue; }
        if (/linkprotect\.cudasvc\.com$/.test(host) && x.searchParams.get("a")) { u = x.searchParams.get("a"); steps.push("Barracuda Link Protection"); continue; }
        if (/protect-[a-z]+\.mimecast\.com$/.test(host)) { steps.push("Mimecast (the real address is only known to Mimecast)"); }
      } catch (e) {}
      break;
    }
    return { url: u, orig: o, via: steps };
  }
  var BRANDS = ["microsoft", "office", "outlook", "office365", "microsoftonline", "live", "google", "gmail", "apple", "icloud", "paypal", "amazon", "docusign", "dropbox", "adobe", "wellsfargo", "chase", "bankofamerica", "citibank", "netflix", "linkedin", "facebook", "instagram", "whatsapp", "fedex", "ups", "dhl", "usps", "coinbase", "binance", "okta", "zoom", "slack", "sharepoint", "onedrive", "intuit", "irs", "hmrc", "americanexpress", "capitalone"];
  function lev(a, b) { if (a === b) return 0; var m = a.length, n = b.length, d = []; for (var i = 0; i <= m; i++) d[i] = [i]; for (var j = 0; j <= n; j++) d[0][j] = j; for (i = 1; i <= m; i++) for (j = 1; j <= n; j++) d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1)); return d[m][n]; }
  function regDom(h) { var p = String(h || "").toLowerCase().replace(/\.$/, "").split("."); if (p.length <= 2) return p.join("."); var two = /^(co|com|org|net|gov|ac|edu)\.[a-z]{2}$/.test(p.slice(-2).join(".")); return p.slice(two ? -3 : -2).join("."); }
  function lookalike(dom) {
    var d = regDom(dom), label = d.split(".")[0], norm = label.replace(/rn/g, "m").replace(/vv/g, "w").replace(/0/g, "o").replace(/1/g, "l").replace(/3/g, "e").replace(/5/g, "s");
    if (/xn--/.test(dom)) return "uses an internationalised (punycode) name, which can imitate another domain";
    for (var i = 0; i < BRANDS.length; i++) { var b = BRANDS[i];
      if (label === b) return "";
      if (norm === b) return "looks like " + b + " with swapped characters";
      if (b.length >= 5 && lev(label, b) === 1) return "one letter away from " + b;
      if (b.length >= 5 && norm.indexOf(b) > -1 && label !== b) return (label.indexOf(b) > -1 ? "contains the brand name " : "imitates the brand name ") + b + " but is not its domain";
    }
    return "";
  }
  var RISKY = /\.(exe|scr|com|pif|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|lnk|iso|img|vhd|vhdx|one|msi|jar|html?|svg|xll|docm|xlsm|pptm|chm|reg|url)$/i;
  async function emailAnalyze(raw, fname) {
    var out = $("ip-em-out"); out.innerHTML = '<p class="an-s">Reading the message…</p>';
    var M = parseMime(raw.replace(/^\uFEFF/, "")), H = M.H;
    var from = decWord(hget(H, "from")), rpt = decWord(hget(H, "reply-to")), rp = hget(H, "return-path"), subj = decWord(hget(H, "subject")), date = hget(H, "date"), mid = hget(H, "message-id");
    var addr = function (s) { var all = String(s).match(/<([^<>]+@[^<>]+)>/g); if (all) return all[all.length - 1].slice(1, -1).trim().toLowerCase(); var m = String(s).match(/([^\s<>"]+@[^\s<>"]+)/); return m ? m[1].toLowerCase() : ""; };
    var fA = addr(from), rA = addr(rpt), pA = addr(rp), fD = fA.split("@")[1] || "", disp = String(from).replace(/<[^<>]*>\s*$/, "").replace(/"/g, "").trim();
    var ar = hall(H, "authentication-results").join(" ; ") + " " + hall(H, "arc-authentication-results").join(" ; ");
    var res = function (k) { var m = ar.match(new RegExp("\\b" + k + "=([a-z]+)", "i")); return m ? m[1].toLowerCase() : ""; };
    var spf = res("spf") || ((hget(H, "received-spf").match(/^\s*([a-z]+)/i) || [])[1] || "").toLowerCase(), dkim = res("dkim"), dmarc = res("dmarc"), comp = res("compauth");
    var rec = hall(H, "received").map(function (r) { var ip = (r.match(/\[((?:\d{1,3}\.){3}\d{1,3}|[0-9a-f:]{6,})\]/i) || r.match(/\(((?:\d{1,3}\.){3}\d{1,3})\)/) || [])[1] || "";
      return { from: ((r.match(/from\s+(\S+)/i) || [])[1] || ""), by: ((r.match(/by\s+(\S+)/i) || [])[1] || ""), ip: ip, when: (r.split(";").pop() || "").trim() }; }).reverse();
    var firstExt = rec.filter(function (x) { return x.ip && !isPrivate(x.ip); })[0] || null;
    var xip = hget(H, "x-originating-ip").replace(/[\[\]]/g, "");
    /* links and indicators from every text part */
    var urls = {}, text = "", atts = [];
    for (var i = 0; i < M.parts.length; i++) { var p = M.parts[i];
      if (p.attach && p.bytes) { atts.push(p); continue; }
      if (/text\/(plain|html)/.test(p.ct)) { text += "\n" + p.text;
        if (p.ct === "text/html") { var re = /<a\b[^>]*href\s*=\s*["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi, m; while ((m = re.exec(p.text))) { var h = m[1].replace(/&amp;/g, "&"), shown = m[2].replace(/<[^>]+>/g, "").trim(); if (/^https?:/i.test(h)) urls[h] = urls[h] || shown; } }
      } }
    (text.match(/https?:\/\/[^\s"'<>)\]]+/gi) || []).forEach(function (u) { if (!(u in urls)) urls[u] = ""; });
    var links = Object.keys(urls).slice(0, 200).map(function (u) { var w = unwrap(u), host = ""; try { host = new URL(w.url).hostname; } catch (e) {}
      var shownHost = ""; var sm = String(urls[u]).match(/([a-z0-9-]+\.)+[a-z]{2,}/i); if (sm) shownHost = sm[0].toLowerCase();
      return { url: w.url, via: w.via, host: host, shown: urls[u], mismatch: shownHost && host && regDom(shownHost) !== regDom(host), look: lookalike(host) }; });
    /* signals */
    var S = [], score = 0, seenS = {}, add = function (lv, t, pts) { if (seenS[t]) return; seenS[t] = 1; S.push([lv, t]); score += pts || 0; };
    if (spf) add(spf === "pass" ? "ok" : "bad", "SPF " + spf + (spf === "pass" ? ": the sending server is allowed to send for its envelope domain" : ": the sending server is not authorised for its domain"), spf === "pass" ? 0 : /fail|softfail/.test(spf) ? 25 : 10);
    if (dkim) add(dkim === "pass" ? "ok" : "bad", "DKIM " + dkim + (dkim === "pass" ? ": the message was signed and not altered" : ": the signature is missing or broken"), dkim === "pass" ? 0 : 15);
    if (dmarc) add(dmarc === "pass" ? "ok" : "bad", "DMARC " + dmarc + (dmarc === "pass" ? ": the From domain's own policy is satisfied" : ": the visible From domain is not proven"), dmarc === "pass" ? 0 : 30);
    if (comp && comp !== "pass") add("bad", "Microsoft composite authentication " + comp, 15);
    if (!spf && !dkim && !dmarc) add("warn", "No authentication results in the headers. Paste the headers as your mail server received them (from the original message, not a forward).", 0);
    if (rA && fD && rA.split("@")[1] !== fD) add("warn", "Replies go to a different domain (" + rA.split("@")[1] + ") than the sender (" + fD + ")", 15);
    if (pA && fD && regDom(pA.split("@")[1]) !== regDom(fD)) add("warn", "Bounce address domain (" + pA.split("@")[1] + ") differs from the From domain; common for mailing services, suspicious otherwise", 5);
    var dispDom = (disp.match(/([a-z0-9-]+\.)+[a-z]{2,}/i) || [])[0]; if (dispDom && fD && regDom(dispDom) !== regDom(fD)) add("bad", "The display name shows " + dispDom + " but the real sender is " + fD, 20);
    var la = lookalike(fD); if (la) add("bad", "Sender domain " + fD + " " + la, 30);
    if (/^(free|gmail|outlook|hotmail|yahoo|aol|proton|icloud|gmx|mail)\./.test(fD) && /bank|invoice|payroll|it support|helpdesk|microsoft|paypal|security/i.test(disp)) add("warn", "A free mail account is using an official-sounding name (" + disp + ")", 15);
    links.forEach(function (l) { if (l.look) add("bad", "Link to " + l.host + ": " + l.look, 25); if (l.mismatch) add("bad", "A link shows one address but goes to " + l.host, 20); });
    atts.forEach(function (a) { if (RISKY.test(a.name)) add("bad", "Risky attachment type: " + a.name, 25); else if (/\.(zip|rar|7z)$/i.test(a.name)) add("warn", "Compressed attachment " + a.name + ": check what is inside", 10); });
    if (/\b(urgent|immediately|within 24 hours|suspended|verify your (account|identity)|password (will )?expire|unusual sign-?in|wire transfer|gift card|invoice attached|payment (failed|overdue))\b/i.test(subj + " " + text.slice(0, 20000))) add("warn", "Pressure wording typical of phishing (urgency, account threats or payment requests)", 10);
    /* tagged indicators among links, sender domain and IPs */
    var iocs = {}; links.forEach(function (l) { if (l.host) iocs[l.host] = 1; iocs[l.url] = 1; }); if (fD) iocs[fD] = 1; if (firstExt) iocs[firstExt.ip] = 1; if (xip) iocs[xip] = 1;
    var hits = []; var IO = Object.keys(iocs).slice(0, 120);
    for (var k = 0; k < IO.length; k++) { var c = await check(IO[k]); if (c.verdict.level === "high" || c.verdict.level === "suspicious") hits.push(c); }
    hits.forEach(function (c) { add("bad", (c.verdict.level === "high" ? "Known-bad " : "Listed ") + c.type + " " + defang(c.q) + ": " + c.verdict.why.join("; "), c.verdict.level === "high" ? 40 : 15); });
    /* attachments: hashes, and a button into the file analyzer */
    var ah = [];
    for (var a = 0; a < atts.length; a++) { var at = atts[a]; ah.push({ name: at.name || "(unnamed)", type: at.ct, size: at.bytes.length, sha: await sha256Hex(at.bytes), i: a }); }
    for (a = 0; a < ah.length; a++) { var cc = await check(ah[a].sha); ah[a].v = cc.verdict; if (cc.verdict.level === "high") add("bad", "Attachment " + ah[a].name + " matches a known-bad hash", 50); }
    var lv = score >= 50 ? "high" : score >= 20 ? "suspicious" : "none", label = lv === "high" ? "Likely phishing" : lv === "suspicious" ? "Suspicious" : "No strong signs of phishing";
    var act = lv === "high" ? "Do not click or open anything. Report it to your security team, block the sender domain and the linked domains, and search mail logs for the same sender or links." : lv === "suspicious" ? "Check with the sender through a known phone number or a fresh message before acting on it. Report it if anything below is unexpected." : "Nothing here points to phishing, but authentication results only prove where a message came from, not that it is safe.";
    var V = { level: lv, label: label, why: [score + " risk points from " + S.filter(function (s) { return s[0] !== "ok"; }).length + " signal" + (S.length === 1 ? "" : "s")], act: act };
    window.__ipEmailAtts = atts;
    var h = verdictCard(V) +
      '<div class="an-c"><h2>Signals</h2><ul class="ip-sig">' + S.map(function (s) { return '<li><span class="s-' + s[0] + '">' + (s[0] === "ok" ? "OK" : s[0] === "bad" ? "Risk" : "Check") + '</span> ' + E(s[1]) + '</li>'; }).join("") + '</ul></div>' +
      '<div class="an-c"><h2>Message</h2><table class="ip-tbl"><tbody>' + [["From", from], ["Reply-To", rpt], ["Return-Path", rp], ["Subject", subj], ["Date", date], ["Message-ID", mid], ["Sending IP (first external hop)", firstExt ? firstExt.ip + (firstExt.from ? " (" + firstExt.from + ")" : "") : ""], ["Originating IP (from the client)", xip]].filter(function (r) { return r[1]; }).map(function (r) { return "<tr><td>" + E(r[0]) + "</td><td><code>" + E(r[1]) + "</code></td></tr>"; }).join("") + '</tbody></table></div>' +
      (rec.length ? '<details class="an-c"><summary><b>Relay path (' + rec.length + ' hops, oldest first)</b></summary><table class="ip-tbl"><thead><tr><th>From</th><th>By</th><th>IP</th><th>When</th></tr></thead><tbody>' + rec.map(function (r) { return "<tr><td><code>" + E(r.from) + "</code></td><td><code>" + E(r.by) + "</code></td><td><code>" + E(r.ip) + "</code></td><td>" + E(r.when) + "</td></tr>"; }).join("") + '</tbody></table></details>' : "") +
      '<div class="an-c"><h2>Links (' + links.length + ')</h2>' + (links.length ? '<div class="ip-wrap"><table class="ip-tbl"><thead><tr><th>Goes to</th><th>Shown as</th><th>Notes</th></tr></thead><tbody>' + links.map(function (l) { return "<tr><td><code>" + E(defang(l.url)) + "</code></td><td>" + E(String(l.shown).slice(0, 80)) + "</td><td>" + E([l.via.length ? "unwrapped from " + l.via.join(", ") : "", l.mismatch ? "shown address differs" : "", l.look].filter(Boolean).join("; ")) + "</td></tr>"; }).join("") + '</tbody></table></div>' : '<p class="ip-mut">No links found.</p>') + '</div>' +
      '<div class="an-c"><h2>Attachments (' + ah.length + ')</h2>' + (ah.length ? '<table class="ip-tbl"><thead><tr><th>Name</th><th>Type and size</th><th>SHA-256</th><th></th></tr></thead><tbody>' + ah.map(function (x) { return "<tr><td>" + E(x.name) + (RISKY.test(x.name) ? ' <span class="ip-lv high">risky type</span>' : "") + "</td><td>" + E(x.type) + ", " + x.size.toLocaleString() + " bytes</td><td><code>" + E(x.sha) + "</code></td><td><button class=\"an-btn g\" type=\"button\" data-ip-att=\"" + x.i + "\">Analyze file</button></td></tr>"; }).join("") + '</tbody></table>' : '<p class="ip-mut">No attachments.</p>') + '</div>' +
      '<div class="an-c"><div class="ip-tools"><button class="an-btn g" type="button" id="ip-em-bulk">Look up every link, domain and IP in Bulk lookup</button></div>' + caseBar("email", subj || fname || "Email", V, Object.keys(iocs)) + '</div>';
    out.innerHTML = h;
    out.querySelectorAll("[data-ip-att]").forEach(function (b) { b.onclick = function () { var at = atts[+b.dataset.ipAtt]; var f = new File([at.bytes], at.name || "attachment.bin"); var tb = $("tb-file"); if (tb) tb.click(); if (window.__an && window.__an.analyzeFile) window.__an.analyzeFile(f); }; });
    $("ip-em-bulk").onclick = function () { $("ip-bk-txt").value = Object.keys(iocs).join("\n"); showTab("bulk"); bulkRun(); };
    wireCase(out);
  }

  /* ---------- 2. bulk lookup ---------- */
  var BK = [];
  function extract(text) {
    var t = refang(text), out = [], seen = {}, push = function (x) { x = x.replace(/[),.;'"\]>]+$/, ""); var k = x.toLowerCase(); if (x && !seen[k]) { seen[k] = 1; out.push(x); } };
    (t.match(/https?:\/\/[^\s"'<>]+/gi) || []).forEach(push);
    (t.match(/\bCVE-\d{4}-\d{4,7}\b/gi) || []).forEach(function (x) { push(x.toUpperCase()); });
    (t.match(/\b[a-f0-9]{64}\b|\b[a-f0-9]{40}\b|\b[a-f0-9]{32}\b/gi) || []).forEach(push);
    (t.match(/\bt\d{2}[a-z0-9]{8,}_[0-9a-f]{12}_[0-9a-f]{12}\b/gi) || []).forEach(push);
    (t.match(/\b[^\s@<>"]+@[a-z0-9-]+(\.[a-z0-9-]+)+\b/gi) || []).forEach(push);
    (t.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || []).forEach(push);
    var withoutUrls = t.replace(/https?:\/\/[^\s"'<>]+/gi, " ").replace(/\b[^\s@<>"]+@[^\s<>"]+/g, " ");
    (withoutUrls.match(/\b(?=[a-z0-9-]*[a-z])[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63})*\.(?:[a-z]{2,24}|xn--[a-z0-9-]+)\b/gi) || []).forEach(function (d) { if (!/\.(exe|dll|js|ps1|bat|txt|json|html?|php|png|jpg|zip|docx?|xlsx?|pdf)$/i.test(d)) push(d.toLowerCase()); });
    return out.slice(0, 500);
  }
  async function bulkRun() {
    var list = extract($("ip-bk-txt").value), out = $("ip-bk-out");
    if (!list.length) { out.innerHTML = '<p class="an-s">No indicators found in that text.</p>'; return; }
    out.innerHTML = '<p class="an-s" id="ip-bk-p">Checking ' + list.length + ' indicators…</p>';
    BK = [];
    for (var i = 0; i < list.length; i++) { BK.push(await check(list[i])); if (i % 25 === 0 && $("ip-bk-p")) $("ip-bk-p").textContent = "Checked " + i + " of " + list.length + "…"; }
    var ord = { high: 0, suspicious: 1, none: 2 }; BK.sort(function (a, b) { return ord[a.verdict.level] - ord[b.verdict.level]; });
    var nb = BK.filter(function (r) { return r.verdict.level === "high"; }).length, ns = BK.filter(function (r) { return r.verdict.level === "suspicious"; }).length;
    var V = { level: nb ? "high" : ns ? "suspicious" : "none", label: nb + " malicious or exploited, " + ns + " suspicious, " + (BK.length - nb - ns) + " unknown", why: [BK.length + " indicators checked"], act: nb ? "Block the malicious ones (export below) and search your logs for each." : ns ? "Treat the suspicious ones as leads and check them in your logs." : "Nothing here is known to Argos. Absence is weak evidence." };
    out.innerHTML = verdictCard(V) + '<div class="an-c"><div class="ip-tools"><button class="an-btn" type="button" id="ip-bk-csv">Download CSV</button><button class="an-btn" type="button" id="ip-bk-stix">Download STIX 2.1</button><button class="an-btn g" type="button" id="ip-bk-copy">Copy malicious and suspicious, defanged</button></div>' +
      '<div class="ip-wrap"><table class="ip-tbl"><thead><tr><th>Indicator</th><th>Type</th><th>Verdict</th><th>Attribution</th><th>Evidence</th></tr></thead><tbody>' + BK.map(function (r) {
        var at = r.type === "cve" && r.kev ? r.kev.vendorProject + " " + r.kev.product : r.tag ? [String(r.tag.a || "").split(";")[0], String(r.tag.f || "").split(";")[0]].filter(Boolean).join(" · ") : "";
        return "<tr><td><code>" + E(defang(r.q)) + "</code></td><td>" + E(r.type) + "</td><td><span class=\"ip-lv " + r.verdict.level + "\">" + E(r.verdict.label) + "</span></td><td>" + E(at) + "</td><td>" + E(r.verdict.why.join("; ")) + (r.stories.length ? ' · <a href="' + E(r.stories[0][1]) + '">story</a>' : "") + "</td></tr>"; }).join("") + '</tbody></table></div>' +
      caseBar("bulk", "Bulk lookup of " + BK.length + " indicators", V, BK.filter(function (r) { return r.verdict.level !== "none"; }).map(function (r) { return r.q; })) + '</div>';
    $("ip-bk-csv").onclick = function () { var d = $("ip-bk-def").checked, rows = [["indicator", "type", "verdict", "attribution", "evidence", "action"]].concat(BK.map(function (r) { return [d ? defang(r.q) : r.q, r.type, r.verdict.label, r.tag ? [r.tag.a, r.tag.f].filter(Boolean).join(" | ") : r.kev ? r.kev.vendorProject + " " + r.kev.product : "", r.verdict.why.join("; "), r.verdict.act]; }));
      dl("argos-bulk-" + today() + ".csv", rows.map(function (r) { return r.map(function (c) { c = String(c == null ? "" : c); if (/^[=+\-@]/.test(c)) c = "'" + c; return '"' + c.replace(/"/g, '""') + '"'; }).join(","); }).join("\r\n"), "text/csv"); };
    $("ip-bk-stix").onclick = function () { dl("argos-bulk-" + today() + ".stix.json", JSON.stringify(stix(BK.filter(function (r) { return r.verdict.level !== "none" && r.type !== "cve" && r.type !== "other"; })), null, 2), "application/json"); };
    $("ip-bk-copy").onclick = function () { var t = BK.filter(function (r) { return r.verdict.level !== "none"; }).map(function (r) { return defang(r.q); }).join("\n"); try { navigator.clipboard.writeText(t); this.textContent = "Copied"; } catch (e) {} };
    wireCase(out);
  }
  function stixPattern(r) { var v = r.q.replace(/\\/g, "\\\\").replace(/'/g, "\\'");
    return r.type === "ip" ? "[" + (v.indexOf(":") > -1 ? "ipv6-addr" : "ipv4-addr") + ":value = '" + v + "']" : r.type === "domain" ? "[domain-name:value = '" + v + "']" : r.type === "url" ? "[url:value = '" + v + "']" : r.type === "email" ? "[email-addr:value = '" + v + "']" :
      r.type === "sha256" ? "[file:hashes.'SHA-256' = '" + v + "']" : r.type === "sha1" ? "[file:hashes.'SHA-1' = '" + v + "']" : r.type === "md5" ? "[file:hashes.MD5 = '" + v + "']" : r.type === "ja4" ? "[network-traffic:extensions.'x-ja4' = '" + v + "']" : null; }
  function stix(rows) { var now = new Date().toISOString(), idn = "identity--" + uuid();
    return { type: "bundle", id: "bundle--" + uuid(), objects: [{ type: "identity", spec_version: "2.1", id: idn, created: now, modified: now, name: "Argos Sentinel (browser export)", identity_class: "system" }].concat(rows.map(function (r) { var p = stixPattern(r); return p ? { type: "indicator", spec_version: "2.1", id: "indicator--" + uuid(), created: now, modified: now, created_by_ref: idn, name: r.q, description: r.verdict.label + ": " + r.verdict.why.join("; "), indicator_types: [r.verdict.level === "high" ? "malicious-activity" : "anomalous-activity"], pattern: p, pattern_type: "stix", valid_from: now, confidence: r.verdict.level === "high" ? 70 : 40 } : null; }).filter(Boolean)) }; }

  /* ---------- 3. exposure check ---------- */
  function norm(s) { return String(s || "").toLowerCase().replace(/[_:/\\]+/g, " ").replace(/[^a-z0-9.+# -]/g, " ").replace(/\s+/g, " ").trim(); }
  function parseInventory(text) {
    var items = [], t = text.trim(), j = null;
    if (/^[\[{]/.test(t)) { try { j = JSON.parse(t); } catch (e) { j = null; } }
    if (j) {
      if (Array.isArray(j.components)) j.components.forEach(function (c) { items.push({ name: [c.group, c.name].filter(Boolean).join(" "), ver: c.version || "", cpe: c.cpe || "", purl: c.purl || "" }); });
      else if (Array.isArray(j.packages) && j.spdxVersion) j.packages.forEach(function (p) { var cpe = ((p.externalRefs || []).filter(function (x) { return /cpe/.test(x.referenceType); })[0] || {}).referenceLocator || ""; var purl = ((p.externalRefs || []).filter(function (x) { return x.referenceType === "purl"; })[0] || {}).referenceLocator || ""; items.push({ name: p.name, ver: p.versionInfo || "", cpe: cpe, purl: purl }); });
      else if (j.packages && typeof j.packages === "object") Object.keys(j.packages).forEach(function (k) { if (!k) return; var nm = k.replace(/^.*node_modules\//, ""); items.push({ name: nm, ver: j.packages[k].version || "", purl: "pkg:npm/" + nm + "@" + (j.packages[k].version || "") }); });
      else if (j.dependencies || j.devDependencies) [j.dependencies || {}, j.devDependencies || {}].forEach(function (d) { Object.keys(d).forEach(function (k) { var v = String(d[k]).replace(/^[\^~>=<\s]+/, ""); items.push({ name: k, ver: v, purl: "pkg:npm/" + k + "@" + v }); }); });
      return items;
    }
    t.split(/\r?\n/).forEach(function (line) {
      var l = line.replace(/#.*$/, "").trim(); if (!l) return;
      var m;
      if ((m = l.match(/^cpe:2\.3:[aho]:([^:]+):([^:]+):([^:]*)/i))) { items.push({ name: m[1].replace(/_/g, " ") + " " + m[2].replace(/_/g, " "), ver: m[3] === "*" ? "" : m[3], cpe: l }); return; }
      if ((m = l.match(/^([A-Za-z0-9_.\-\[\]]+)\s*(==|>=|<=|~=|===)\s*([A-Za-z0-9_.\-+]+)/))) { var nm = m[1].replace(/\[.*\]/, ""); items.push({ name: nm, ver: m[3], purl: "pkg:pypi/" + nm.toLowerCase() + "@" + m[3] }); return; }
      if (/,/.test(l)) { var c = l.split(",").map(function (x) { return x.replace(/^"|"$/g, "").trim(); }).filter(Boolean); if (/^(vendor|name|product|software)$/i.test(c[0])) return; var ver = c.filter(function (x) { return /^\d+(\.\d+)+/.test(x); })[0] || ""; items.push({ name: c.filter(function (x) { return x !== ver; }).slice(0, 2).join(" "), ver: ver }); return; }
      var vm = l.match(/\s(v?\d+(?:\.\d+)+[a-z0-9.\-]*)\s*$/i); items.push({ name: vm ? l.slice(0, vm.index).trim() : l, ver: vm ? vm[1] : "" });
    });
    return items;
  }
  var STOP = { server: 1, software: 1, the: 1, for: 1, and: 1, of: 1, inc: 1, corp: 1, corporation: 1, ltd: 1, edition: 1, enterprise: 1, version: 1, x64: 1, x86: 1, windows: 0 };
  function toks(s) { return norm(s).split(" ").filter(function (w) { return w.length > 1 && !STOP[w] && !/^v?\d/.test(w); }); }
  async function expRun(text) {
    var out = $("ip-ex-out"), items = parseInventory(text);
    if (!items.length) { out.innerHTML = '<p class="an-s">No products found. Put one product per line, or paste an SBOM or package file.</p>'; return; }
    out.innerHTML = '<p class="an-s">Matching ' + items.length + ' items against CISA\'s exploited list…</p>';
    var K = await kev(), EP = await epss(), V = Object.keys(K).map(function (k) { return K[k]; });
    var idx = V.map(function (v) { return { v: v, vt: toks(v.vendorProject), pt: toks(v.product) }; });
    var hits = [];
    items.forEach(function (it) {
      var cpeV = "", cpeP = ""; var cm = String(it.cpe || "").match(/^cpe:2\.3:[aho]:([^:]+):([^:]+)/i); if (cm) { cpeV = cm[1].replace(/_/g, " "); cpeP = cm[2].replace(/_/g, " "); }
      var T = toks(it.name + " " + cpeV + " " + cpeP); if (!T.length) return;
      var set = {}; T.forEach(function (w) { set[w] = 1; });
      idx.forEach(function (x) {
        if (!x.pt.length) return;
        var pAll = x.pt.every(function (w) { return set[w]; }), vAny = !x.vt.length || x.vt.some(function (w) { return set[w]; });
        if (x.pt.join(" ") === x.vt.join(" ") && T.some(function (w) { return x.vt.indexOf(w) < 0 && !/^(http|httpd|server|web)$/.test(w); })) return;   /* "Apache Apache" is the web server, not every Apache product */
        var generic = x.pt.length === 1 && /^(windows|server|office|linux|kernel|router|firewall|vpn|gateway|plugin|browser|framework|multiple|products?)$/.test(x.pt[0]);
        if (pAll && vAny && !(generic && !x.vt.some(function (w) { return set[w]; }))) hits.push({ it: it, v: x.v });
      });
    });
    var seen = {}, rows = [];
    hits.forEach(function (h) { var k = h.v.cveID + "|" + h.it.name; if (seen[k]) return; seen[k] = 1;
      var e = (EP[h.v.cveID] || {}).epss || 0, due = h.v.dueDate, rw = h.v.knownRansomwareCampaignUse === "Known", age = (Date.now() - Date.parse(h.v.dateAdded)) / 864e5;
      rows.push({ it: h.it, v: h.v, e: e, rw: rw, score: (rw ? 3 : 0) + 4 * e + (age <= 30 ? 2 : age <= 180 ? 1 : 0) }); });
    rows.sort(function (a, b) { return b.score - a.score; });
    var byItem = {}; rows.forEach(function (r) { (byItem[r.it.name] = byItem[r.it.name] || []).push(r); });
    var nItems = Object.keys(byItem).length, nRw = rows.filter(function (r) { return r.rw; }).length;
    var Vd = { level: rows.length ? (nRw ? "high" : "suspicious") : "none", label: rows.length ? nItems + " of " + items.length + " items match " + rows.length + " exploited vulnerabilit" + (rows.length > 1 ? "ies" : "y") : "No matches on CISA's exploited list",
      why: rows.length ? [nRw + " used in ransomware campaigns", "CISA's list has no version ranges, so check each version against the vendor advisory"] : [items.length + " items checked; open-source packages are rarely on CISA's list, use the OSV check below"],
      act: rows.length ? "Patch the top rows first. Where a product is end-of-life or has no fix, isolate it or take it off the internet." : "Keep the list current and check again after each Daily brief." };
    var osvable = items.filter(function (i) { return /^pkg:(npm|pypi)\//.test(i.purl || "") && i.ver; });
    out.innerHTML = verdictCard(Vd) + (rows.length ? '<div class="an-c"><h2>Patch first</h2><div class="ip-wrap"><table class="ip-tbl"><thead><tr><th>Your item</th><th>Exploited vulnerability</th><th>Why now</th><th>Federal fix date</th></tr></thead><tbody>' + rows.slice(0, 200).map(function (r) {
        return "<tr><td>" + E(r.it.name) + (r.it.ver ? " <span class=\"ip-mut\">" + E(r.it.ver) + "</span>" : "") + "</td><td><a href=\"vulns.html?q=" + encodeURIComponent(r.v.cveID) + "\">" + E(r.v.cveID) + "</a><div class=\"ip-mut\">" + E(r.v.vulnerabilityName) + "</div></td><td>" + [r.rw ? '<span class="ip-lv high">used by ransomware</span>' : "", r.e >= 0.1 ? '<span class="ip-lv suspicious">EPSS ' + Math.round(r.e * 100) + '%</span>' : "", '<span class="ip-lv none">added ' + E(r.v.dateAdded) + "</span>"].join(" ") + "</td><td>" + E(r.v.dueDate) + "</td></tr>"; }).join("") + '</tbody></table></div></div>' : "") +
      (osvable.length ? '<div class="an-c"><h2>Open-source packages (' + osvable.length + ')</h2><p class="an-s">CISA\'s list rarely covers libraries. OSV.dev, run by Google, knows the vulnerabilities in npm and PyPI packages by exact version. Checking sends only the package names and versions to OSV.dev.</p><button class="an-btn" type="button" id="ip-ex-osv">Check ' + osvable.length + ' packages with OSV.dev</button><div id="ip-ex-osvo"></div></div>' : "") +
      '<div class="an-c">' + caseBar("exposure", "Exposure check of " + items.length + " items", Vd, rows.slice(0, 30).map(function (r) { return r.v.cveID; })) + '</div>';
    if ($("ip-ex-osv")) $("ip-ex-osv").onclick = function () { osvRun(osvable); };
    wireCase(out);
  }
  async function osvRun(list) {
    var o = $("ip-ex-osvo"); o.innerHTML = '<p class="an-s">Asking OSV.dev…</p>';
    try {
      var res = [], chunk = 500;
      for (var i = 0; i < list.length; i += chunk) {
        var q = { queries: list.slice(i, i + chunk).map(function (it) { var m = it.purl.match(/^pkg:(npm|pypi)\/(.+)@(.+)$/); return { package: { name: m[2], ecosystem: m[1] === "npm" ? "npm" : "PyPI" }, version: m[3] }; }) };
        var r = await fetch("https://api.osv.dev/v1/querybatch", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(q) });
        if (!r.ok) throw new Error("OSV.dev answered " + r.status);
        var j = await r.json(); (j.results || []).forEach(function (x, k) { if (x.vulns && x.vulns.length) res.push({ it: list[i + k], ids: x.vulns.map(function (v) { return v.id; }) }); });
      }
      var K = await kev();
      o.innerHTML = res.length ? '<table class="ip-tbl"><thead><tr><th>Package</th><th>Known vulnerabilities (OSV)</th></tr></thead><tbody>' + res.map(function (x) { return "<tr><td>" + E(x.it.name) + " <span class=\"ip-mut\">" + E(x.it.ver) + "</span></td><td>" + x.ids.slice(0, 12).map(function (id) { return '<a href="https://osv.dev/vulnerability/' + encodeURIComponent(id) + '" target="_blank" rel="noopener">' + E(id) + "</a>" + (K[id] ? ' <span class="ip-lv high">exploited</span>' : ""); }).join(", ") + (x.ids.length > 12 ? " and " + (x.ids.length - 12) + " more" : "") + "</td></tr>"; }).join("") + "</tbody></table>" : '<p class="an-s">OSV.dev knows no vulnerabilities in these package versions.</p>';
    } catch (e) { o.innerHTML = '<p class="an-s">OSV.dev could not be reached from this page (' + E(e.message || e) + '). Nothing else was affected.</p>'; }
  }

  /* ---------- 6. cases (shared with the Data Lab's "My cases") ---------- */
  var CK = "argos.dl.cases";
  function casesGet() { var a = ls(CK, []); return Array.isArray(a) ? a : []; }
  function casesPut(a) { lsw(CK, a); }
  function caseBar(kind, title, v, iocs) {
    var C = casesGet(), id = "ipcs" + Math.random().toString(36).slice(2, 8);
    window.__ipPending = window.__ipPending || {}; window.__ipPending[id] = { kind: kind, title: title, verdict: v ? v.label : "", level: v ? v.level : "", iocs: (iocs || []).slice(0, 200), t: new Date().toISOString(), link: location.pathname.split("/").pop() + location.search + location.hash };
    return '<div class="ip-case" data-ipc="' + id + '"><select class="an-sel" aria-label="Case to save to"><option value="">Save to a new case…</option>' + C.map(function (c, i) { return '<option value="' + i + '">' + E(c.name) + "</option>"; }).join("") + '</select><button class="an-btn g" type="button">Save to case</button><span class="ip-mut"></span></div>';
  }
  function wireCase(root) {
    (root || document).querySelectorAll("[data-ipc]").forEach(function (box) { if (box.dataset.w) return; box.dataset.w = 1;
      box.querySelector("button").onclick = function () { var it = window.__ipPending[box.dataset.ipc], C = casesGet(), sel = box.querySelector("select").value, c;
        if (sel === "") { var nm = prompt("Name for the new case", it.title.slice(0, 60)); if (!nm) return; c = { id: "c" + Date.now().toString(36), name: nm.slice(0, 60), saved: new Date().toISOString(), q: (it.iocs[0] || ""), depth: 2, sel: [], links: [], tags: {}, notes: "", items: [] }; C.push(c); }
        else c = C[+sel];
        c.items = c.items || []; c.items.push(it); c.saved = new Date().toISOString(); casesPut(C);
        box.querySelector(".ip-mut").textContent = "Saved to \u201c" + c.name + "\u201d."; };
    });
  }
  function report(c) {
    var L = ["# " + c.name, "", "Case exported from Argos Sentinel on " + new Date().toISOString().slice(0, 16).replace("T", " ") + " UTC. Indicators are defanged.", ""];
    if (c.notes) L.push("## Notes", "", c.notes, "");
    L.push("## Timeline", "");
    (c.items || []).forEach(function (it) { L.push("- " + String(it.t).slice(0, 16).replace("T", " ") + " \u2014 " + it.kind + ": " + it.title + (it.verdict ? " (" + it.verdict + ")" : "")); });
    var all = {}; (c.items || []).forEach(function (it) { (it.iocs || []).forEach(function (x) { all[x] = 1; }); });
    var ks = Object.keys(all); if (ks.length) { L.push("", "## Indicators (" + ks.length + ")", ""); ks.forEach(function (x) { L.push("- `" + defang(x) + "`"); }); }
    if (c.q) L.push("", "Data Lab search for this case: " + c.q);
    return L.join("\n");
  }
  function renderCases() {
    var o = $("ip-cs-out"); if (!o) return; var C = casesGet();
    o.innerHTML = C.length ? "<ul>" + C.map(function (c, i) { var its = c.items || [];
      return '<li><b>' + E(c.name) + '</b> <span class="ip-mut">saved ' + E(String(c.saved || "").slice(0, 10)) + " · " + its.length + " item" + (its.length === 1 ? "" : "s") + (c.q ? " · Data Lab search \u201c" + E(c.q) + "\u201d" : "") + '</span>' +
        '<div class="ip-tl">' + its.slice(-12).map(function (it) { return '<div><span class="ip-lv ' + E(it.level || "none") + '">' + E(it.kind) + '</span> ' + E(it.title) + (it.verdict ? ' <span class="ip-mut">' + E(it.verdict) + "</span>" : "") + ' <span class="ip-mut">' + E(String(it.t).slice(0, 16).replace("T", " ")) + "</span></div>"; }).join("") + (its.length > 12 ? '<div class="ip-mut">and ' + (its.length - 12) + ' earlier</div>' : "") + '</div>' +
        '<textarea class="an-ta" data-cn="' + i + '" style="min-height:60px;margin-top:8px" placeholder="Notes for this case" aria-label="Notes for ' + E(c.name) + '">' + E(c.notes || "") + '</textarea>' +
        '<div class="ip-tools"><button class="an-btn g" type="button" data-cr="' + i + '">Report (Markdown, defanged)</button><button class="an-btn g" type="button" data-cj="' + i + '">Export JSON</button>' + (c.q ? '<a class="an-btn g" href="datalab.html#q=' + encodeURIComponent(c.q) + '">Open in Data Lab</a>' : "") + '<button class="an-btn g" type="button" data-cd="' + i + '">Delete</button></div></li>'; }).join("") + "</ul>" : '<p class="ip-mut">No cases yet. Use "Save to case" under any result, or create one above.</p>';
    o.querySelectorAll("[data-cn]").forEach(function (t) { t.onchange = function () { var C2 = casesGet(); C2[+t.dataset.cn].notes = t.value.slice(0, 5000); casesPut(C2); }; });
    o.querySelectorAll("[data-cr]").forEach(function (b) { b.onclick = function () { var c = casesGet()[+b.dataset.cr]; dl("case-" + c.name.replace(/[^\w-]+/g, "-") + ".md", report(c), "text/markdown"); }; });
    o.querySelectorAll("[data-cj]").forEach(function (b) { b.onclick = function () { var c = casesGet()[+b.dataset.cj]; dl("case-" + c.name.replace(/[^\w-]+/g, "-") + ".json", JSON.stringify({ argosCases: 1, cases: [c] }, null, 2), "application/json"); }; });
    o.querySelectorAll("[data-cd]").forEach(function (b) { b.onclick = function () { var C2 = casesGet(), c = C2[+b.dataset.cd]; if (!confirm("Delete the case \u201c" + c.name + "\u201d from this browser?")) return; C2.splice(+b.dataset.cd, 1); casesPut(C2); renderCases(); }; });
  }

  /* ---------- 7. lookup result: verdict, honeypot, pivot map, Navigator layer, save to case ---------- */
  function pivotSvg(center, nodes) {
    if (!nodes.length) return "";
    var W = 760, H = 300, cx = W / 2, cy = H / 2, n = Math.min(nodes.length, 18), col = { actor: "#FF8A80", family: "#FFD27A", technique: "#9FC0EA", cve: "#C58BFF", story: "#7BE0C3" };
    var s = '<svg class="ip-graph" viewBox="0 0 ' + W + " " + H + '" role="img" aria-label="Connections of ' + E(center) + '">';
    var pts = nodes.slice(0, n).map(function (nd, i) { var a = -Math.PI / 2 + i * 2 * Math.PI / n, rx = 300, ry = 115; return { nd: nd, x: cx + rx * Math.cos(a), y: cy + ry * Math.sin(a) }; });
    pts.forEach(function (p) { s += '<line x1="' + cx + '" y1="' + cy + '" x2="' + p.x.toFixed(1) + '" y2="' + p.y.toFixed(1) + '" stroke="rgba(255,255,255,.18)"/>'; });
    s += '<circle cx="' + cx + '" cy="' + cy + '" r="7" fill="#fff"/><text x="' + cx + '" y="' + (cy + 24) + '" text-anchor="middle" style="font-weight:700">' + E(center.length > 40 ? center.slice(0, 38) + "\u2026" : center) + "</text>";
    pts.forEach(function (p) { var nd = p.nd, lab = nd.label.length > 26 ? nd.label.slice(0, 24) + "\u2026" : nd.label, anchor = p.x < cx - 20 ? "end" : p.x > cx + 20 ? "start" : "middle", dx = anchor === "end" ? -10 : anchor === "start" ? 10 : 0;
      s += '<a href="' + E(nd.href) + '"' + (/^https?:/.test(nd.href) ? ' target="_blank" rel="noopener"' : "") + '><circle cx="' + p.x.toFixed(1) + '" cy="' + p.y.toFixed(1) + '" r="5.5" fill="' + col[nd.kind] + '"/><text x="' + (p.x + dx).toFixed(1) + '" y="' + (p.y + 4).toFixed(1) + '" text-anchor="' + anchor + '"><title>' + E(nd.kind + ": " + nd.label) + "</title>" + E(lab) + "</text></a>"; });
    s += "</svg>";
    var legend = Object.keys(col).filter(function (k) { return nodes.some(function (x) { return x.kind === k; }); }).map(function (k) { return '<span class="ip-mut" style="margin-right:12px"><span style="display:inline-block;width:9px;height:9px;border-radius:50%;background:' + col[k] + ';margin-right:5px"></span>' + k + "</span>"; }).join("");
    return '<div class="an-c"><h2>Connections</h2>' + s + '<div>' + legend + (nodes.length > n ? '<span class="ip-mut">' + (nodes.length - n) + " more not drawn</span>" : "") + "</div></div>";
  }
  function techniquesOf(tag) { return String((tag && tag.q) || "").split(";").filter(function (x) { return /^T\d{4}/.test(x); }); }
  function navLayer(name, techs, desc) {
    var u = {}; techs.forEach(function (t) { u[t] = (u[t] || 0) + 1; });
    return { name: name.slice(0, 60), versions: { attack: "16", navigator: "5.1.0", layer: "4.5" }, domain: "enterprise-attack", description: desc || "Exported from Argos Sentinel", techniques: Object.keys(u).map(function (t) { return { techniqueID: t, score: u[t], color: "#7AA7E0", comment: "Argos Sentinel" }; }), gradient: { colors: ["#ffffff", "#7AA7E0"], minValue: 0, maxValue: Math.max.apply(null, Object.keys(u).map(function (k) { return u[k]; }).concat([1])) } };
  }
  async function onLookup(ev) {
    var d = ev.detail || {}, o = $("lkx-o"); if (!o || !d.q) return;
    if (d.type === "name" || d.type === "gid") return;
    var r = await check(d.q); if (r.q !== refang(d.q).toLowerCase() && r.q !== d.q) {}
    var top = document.createElement("div"); top.className = "ip-top"; top.innerHTML = verdictCard(r.verdict);
    o.insertBefore(top, o.firstChild);
    var nodes = [];
    if (r.tag) {
      String(r.tag.a || "").split(";").filter(Boolean).forEach(function (a) { nodes.push({ kind: "actor", label: a, href: "actors.html?q=" + encodeURIComponent(a) }); });
      String(r.tag.f || "").split(";").filter(Boolean).forEach(function (f) { nodes.push({ kind: "family", label: f, href: "investigate.html?q=" + encodeURIComponent(f) }); });
      techniquesOf(r.tag).slice(0, 8).forEach(function (t) { nodes.push({ kind: "technique", label: t, href: "https://attack.mitre.org/techniques/" + t.replace(".", "/") + "/" }); });
      String(r.tag.v || "").split(";").filter(Boolean).forEach(function (c) { nodes.push({ kind: "cve", label: c, href: "vulns.html?q=" + encodeURIComponent(c) }); });
    }
    r.stories.forEach(function (s) { nodes.push({ kind: "story", label: String(s[0]).split(":")[0], href: s[1] }); });
    var extra = document.createElement("div");
    var H2 = await hp();
    var hpNote = r.type === "ip" ? "Our honeypot does not publish the addresses that connect to it, so an IP cannot be matched here." : r.hp ? r.hp + "." : H2 ? "Not seen on our honeypot in the published window" + (H2.through ? " (data through " + String(H2.through).slice(0, 10) + ")" : "") + "." : "";
    var techs = techniquesOf(r.tag);
    extra.innerHTML = pivotSvg(r.q, nodes) + '<div class="an-c"><h2>Our honeypot</h2><p class="an-s">' + E(hpNote) + '</p>' + (techs.length ? '<div class="ip-tools"><button class="an-btn g" type="button" id="ip-nav">Download ATT&amp;CK Navigator layer (' + techs.length + ' techniques)</button></div>' : "") + caseBar("lookup", r.q, r.verdict, [r.q]) + "</div>";
    o.appendChild(extra);
    if ($("ip-nav")) $("ip-nav").onclick = function () { dl("attack-layer-" + r.q.replace(/[^\w.-]+/g, "_").slice(0, 40) + ".json", JSON.stringify(navLayer("Argos: " + r.q, techs, "Techniques tagged to " + defang(r.q) + " in ARGOS-Data"), null, 2), "application/json"); };
    wireCase(o);
  }
  document.addEventListener("lkx:done", function (e) { onLookup(e).catch(function () {}); });

  /* ---------- 4, 5, 7 for file and script analyses ---------- */
  var LASTFILE = null;
  document.addEventListener("change", function (e) { if (e.target && e.target.id === "an-file" && e.target.files[0]) LASTFILE = e.target.files[0]; }, true);
  document.addEventListener("drop", function (e) { var f = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]; if (f && $("pn-file") && !$("pn-file").hidden) LASTFILE = f; }, true);
  var COMMON = /^(kernel32|user32|advapi32|ntdll|msvcrt|ws2_32|ole32|shell32|gdi32|comctl32|oleaut32|shlwapi|wininet|crypt32|version)\.dll$|^(GetProcAddress|LoadLibrary[AW]?|GetModuleHandle[AW]?|VirtualAlloc|VirtualProtect|ExitProcess|GetLastError|CloseHandle|malloc|free|memcpy|memset|strlen|printf|__libc_start_main|_initterm|\.text|\.data|\.rdata|\.reloc|\.rsrc|\.bss|GCC: .*|This program cannot be run in DOS mode\.?|Microsoft.*|mscoree\.dll|_CorExeMain|<assembly.*|<\/?trustInfo.*|<requestedExecutionLevel.*|!This program.*)$/i;
  function yaraStr(s) { return '"' + s.replace(/\\/g, "\\\\").replace(/"/g, '\\"').replace(/[\x00-\x1f\x7f]/g, function (c) { return "\\x" + c.charCodeAt(0).toString(16).padStart(2, "0"); }) + '"'; }
  function inner(t) { var w = String(t || "").trim().split(/[\s"'`;|(){}]+/).filter(Boolean); if (w.length > 2) w = w.slice(1, -1); return w.map(function (x) { return x.replace(/^[,.:]+|[,.:]+$/g, ""); }).filter(function (x) { return x.length >= 6 && x.length <= 80; }).sort(function (a, b) { return b.length - a.length; }); }
  function draftYara(r) {
    var name = String(r.name || "sample").replace(/\.[^.]+$/, "").replace(/[^A-Za-z0-9_]/g, "_").replace(/^(\d)/, "_$1").slice(0, 40) || "sample";
    var picks = [], seen = {}, addS = function (s, why) { s = String(s).trim(); if (s.length < 6 || s.length > 80 || seen[s] || COMMON.test(s) || /^[\x20-\x7e]$/.test(s)) return; if (/^[A-Za-z]{6,9}$/.test(s) && /^[a-z]+$|^[A-Z][a-z]+$/.test(s)) return; seen[s] = 1; picks.push([s, why]); };
    (r.findings || []).forEach(function (f) { (f.matches || []).forEach(function (m) { if (m.text && f.sev !== "info") { var best = inner(m.text)[0]; if (best) addS(best.slice(0, 80), "finding: " + f.title); } }); });
    var io = r.iocs || {}; ["urls", "domains", "ips", "emails"].forEach(function (k) { (io[k] || []).slice(0, 6).forEach(function (x) { addS(x, "indicator"); }); });
    (r.strings || []).map(function (s) { return s.s || s; }).filter(function (s) { return typeof s === "string" && /[A-Za-z]/.test(s) && /[^A-Za-z]/.test(s); }).sort(function (a, b) { return b.length - a.length; }).slice(0, 40).forEach(function (s) { if (picks.length < 14) addS(s, "string"); });
    picks = picks.filter(function (p) { return !picks.some(function (q) { return q !== p && q[0].length > p[0].length && q[0].indexOf(p[0]) > -1; }); }).slice(0, 12);
    var D = r.details || {};
    var magic = D.pe && D.pe.ok ? "uint16(0) == 0x5A4D" : D.elf && D.elf.ok ? "uint32(0) == 0x464C457F" : D.macho && D.macho.ok ? "(uint32(0) == 0xFEEDFACF or uint32(0) == 0xCEFAEDFE or uint32(0) == 0xBEBAFECA)" : "";
    var size = r.size || (r.chars ? r.chars : 0), need = Math.max(2, Math.min(picks.length, Math.ceil(picks.length * 0.6)));
    if (!picks.length) return "";
    var L = ["rule Argos_draft_" + name, "{", "    meta:", '        description = "DRAFT generated by Argos Sentinel from one sample. Validate against clean files before use."', '        author = "Argos Sentinel (browser)"', '        date = "' + today() + '"'];
    if (r.hashes && r.hashes.sha256) L.push('        sha256 = "' + r.hashes.sha256 + '"');
    if (D.pe && D.pe.imphash) L.push('        imphash = "' + D.pe.imphash + '"   // with the pe module: pe.imphash() == "' + D.pe.imphash + '"');
    L.push("    strings:");
    picks.forEach(function (p, i) { L.push("        $s" + (i + 1) + " = " + yaraStr(p[0]) + (/[A-Za-z]/.test(p[0]) ? " ascii wide" : "") + "   // " + p[1].slice(0, 60)); });
    L.push("    condition:", "        " + [magic, size ? "filesize < " + Math.max(1, Math.ceil(size * 2 / 1024)) + "KB" : "", need + " of ($s*)"].filter(Boolean).join(" and "), "}");
    return L.join("\n");
  }
  function draftSigma(r) {
    if (r.kind !== "script") return "";
    var toks = [], seen = {};
    (r.findings || []).filter(function (f) { return f.sev !== "info"; }).forEach(function (f) { var w = ((f.matches || [])[0] || {}).text; w = inner(w)[0]; if (w && !seen[w.toLowerCase()]) { seen[w.toLowerCase()] = 1; toks.push(w); } });
    toks = toks.filter(function (t) { return !toks.some(function (u) { return u !== t && u.length > t.length && u.indexOf(t) > -1; }); }).slice(0, 6); if (!toks.length) return "";
    var lang = r.lang || "", ps = /powershell/.test(lang), lin = /bash|sh/.test(lang);
    var techs = {}; (r.findings || []).forEach(function (f) { if (f.attack) String(f.attack).split(/[;,\s]+/).forEach(function (t) { if (/^T\d{4}/.test(t)) techs[t] = 1; }); });
    var field = ps ? "ScriptBlockText|contains|all" : "CommandLine|contains|all";
    var L = ["title: DRAFT - behaviour seen in " + String(r.name || "pasted script").slice(0, 60), "id: " + uuid(), "status: experimental", "description: Generated by Argos Sentinel from one script. Validate against normal admin activity before deploying.", "author: Argos Sentinel (browser)", "date: " + today().replace(/-/g, "/"),
      "tags:"].concat(Object.keys(techs).slice(0, 6).map(function (t) { return "    - attack." + t.toLowerCase(); }));
    L = L.concat(["logsource:", ps ? "    product: windows\n    category: ps_script" : lin ? "    product: linux\n    category: process_creation" : "    product: windows\n    category: process_creation", "detection:", "    selection:", "        " + field + ":"]);
    var need = toks.length >= 2 ? toks.slice(0, 2) : toks;
    need.forEach(function (t) { L.push("            - '" + t.replace(/'/g, "''") + "'"); });
    L.push("    condition: selection");
    if (toks.length > need.length) { L.push("# Other strings from the same script, if you want to tighten or widen the rule:"); toks.slice(need.length).forEach(function (t) { L.push("#   - '" + t.replace(/'/g, "''") + "'"); }); }
    L.push("falsepositives:", "    - Administrators and software installers that use the same commands", "level: medium");
    return L.join("\n");
  }
  function afterAnalysis() {
    var out = $("an-out"); if (!out || out.querySelector(".ip-an") || !window.__an || !window.__an.hist) return;
    var r = (window.__an.hist() || [])[0]; if (!r || r.saved || !out.querySelector(".an-v")) return;
    var box = document.createElement("div"); box.className = "ip-an";
    var y = draftYara(r), sg = draftSigma(r), techs = [];
    (r.findings || []).forEach(function (f) { if (f.attack) String(f.attack).split(/[;,\s]+/).forEach(function (t) { if (/^T\d{4}/.test(t)) techs.push(t); }); });
    var sha = r.hashes && r.hashes.sha256, h = "";
    if (y || sg) h += '<div class="an-c"><h2>Draft detection rules</h2><p class="an-s">Starting points built from this one sample. Test them against clean files and normal activity before you deploy them; a rule from a single sample is easy to evade and can match harmless files.</p>' +
      (y ? '<h3 style="margin:12px 0 6px">YARA</h3><pre class="ip-pre" id="ip-yara">' + E(y) + '</pre><div class="ip-tools"><button class="an-btn g" type="button" data-ipdl="yara">Download .yar</button><button class="an-btn g" type="button" data-ipcp="ip-yara">Copy</button></div>' : "") +
      (sg ? '<h3 style="margin:12px 0 6px">Sigma</h3><pre class="ip-pre" id="ip-sigma">' + E(sg) + '</pre><div class="ip-tools"><button class="an-btn g" type="button" data-ipdl="sigma">Download .yml</button><button class="an-btn g" type="button" data-ipcp="ip-sigma">Copy</button></div>' : "") + "</div>";
    if (techs.length) h += '<div class="an-c"><h2>ATT&amp;CK</h2><p class="an-s">' + E(Array.from(new Set(techs)).join(", ")) + '</p><div class="ip-tools"><button class="an-btn g" type="button" id="ip-anav">Download Navigator layer</button></div></div>';
    var DD = r.details || {}, isBin = (DD.pe && DD.pe.ok) || (DD.elf && DD.elf.ok);
    if (isBin) h += '<div class="an-c"><h2>Disassembly</h2><p class="an-s">The first instructions at the program\'s entry point, decoded from the bytes without running them. Capstone, the disassembler, is loaded only when you ask (about 3 MB, once).</p><div class="ip-tools"><button class="an-btn" type="button" id="ip-dis-go">Disassemble the entry point</button><label class="an-s">Instructions <select class="an-sel" id="ip-dis-n"><option>100</option><option selected>300</option><option>1000</option></select></label></div><div id="ip-dis-o"></div></div>';
    h += '<div class="an-c"><h2>Our honeypot</h2><p class="an-s" id="ip-an-hp">Checking…</p>' + caseBar(r.kind === "script" ? "script" : r.kind === "indicators" ? "indicators" : "file", r.name || (sha ? sha.slice(0, 16) : "analysis"), { label: (r.verdict || {}).label || "", level: /high|critical/.test((r.verdict || {}).level) ? "high" : /suspicious|medium|low/.test((r.verdict || {}).level) ? "suspicious" : "none" }, [sha].concat((r.iocs && r.iocs.domains) || [], (r.iocs && r.iocs.ips) || [], (r.iocs && r.iocs.urls) || []).filter(Boolean)) + "</div>";
    box.innerHTML = h;
    var anchor = out.querySelector(".an-c:last-of-type"); out.appendChild(box);
    box.querySelectorAll("[data-ipdl]").forEach(function (b) { b.onclick = function () { var k = b.dataset.ipdl; dl("argos-draft-" + String(r.name || "sample").replace(/[^\w.-]+/g, "_").slice(0, 40) + (k === "yara" ? ".yar" : ".yml"), k === "yara" ? y : sg, "text/plain"); }; });
    box.querySelectorAll("[data-ipcp]").forEach(function (b) { b.onclick = function () { try { navigator.clipboard.writeText($(b.dataset.ipcp).textContent); b.textContent = "Copied"; } catch (e) {} }; });
    if ($("ip-anav")) $("ip-anav").onclick = function () { dl("attack-layer-" + String(r.name || "sample").replace(/[^\w.-]+/g, "_").slice(0, 40) + ".json", JSON.stringify(navLayer("Argos: " + (r.name || "sample"), techs, "Techniques matched by Argos's static rules"), null, 2), "application/json"); };
    if ($("ip-dis-go")) $("ip-dis-go").onclick = function () { disasm(r).catch(function (e) { $("ip-dis-o").innerHTML = '<p class="an-s">' + E(e.message || e) + "</p>"; }); };
    hp().then(function (H) { var el = $("ip-an-hp"); if (!el) return; var hs = [r.hashes && r.hashes.sha256, r.hashes && r.hashes.sha1, r.hashes && r.hashes.md5].filter(Boolean).map(function (x) { return String(x).toLowerCase(); });
      el.textContent = !H ? "Honeypot data is not available right now." : hs.some(function (x) { return H.hashes[x]; }) ? "This exact file was captured by our honeypot: attackers dropped it on our sensor." : "This file has not been captured by our honeypot in the published window."; });
    wireCase(box);
  }
  /* ---------- 5. disassembly ---------- */
  var CS = null;
  function loadCapstone() {
    if (CS) return CS;
    CS = new Promise(function (res, rej) { if (window.MCapstone) return window.MCapstone({ locateFile: function (p) { return "vendor/capstone/" + p; } }).then(res, rej);
      var s = document.createElement("script"); s.src = "vendor/capstone/capstone.js"; s.onload = function () { if (!window.MCapstone) return rej(new Error("The disassembler did not load.")); window.MCapstone({ locateFile: function (p) { return "vendor/capstone/" + p; } }).then(res, rej); };
      s.onerror = function () { rej(new Error("The disassembler is not installed on this site yet (vendor/capstone/ is missing).")); }; document.head.appendChild(s); });
    CS.catch(function () { CS = null; }); return CS;
  }
  function rvaToOff(pe, rva) { var S = pe.sections || []; for (var i = 0; i < S.length; i++) { var s = S[i], va = s.vaddr != null ? s.vaddr : s.va, rs = s.rawSize != null ? s.rawSize : s.rsize, ro = s.rawPtr != null ? s.rawPtr : s.raw != null ? s.raw : s.roff, vs = Math.max(s.vsize || 0, rs || 0); if (rva >= va && rva < va + vs) return ro + (rva - va); } return -1; }
  async function disasm(r) {
    var o = $("ip-dis-o"); if (!LASTFILE) { o.innerHTML = '<p class="an-s">Drop the file again: the browser no longer holds its bytes.</p>'; return; }
    o.innerHTML = '<p class="an-s">Loading the disassembler…</p>';
    var D = r.details || {}, PE = D.pe, EL = D.elf;
    var cs = await loadCapstone(), buf = new Uint8Array(await LASTFILE.arrayBuffer()), n = +$("ip-dis-n").value || 300, arch, mode, off = -1, addr = 0, note = "";
    if (PE && PE.ok) {
      var m = String(PE.machine || "").toLowerCase(), base = parseInt(String(PE.imageBase || "0").replace(/^0x/, ""), 16) || 0;
      if (/arm64|aarch64/.test(m)) { arch = cs.ARCH_ARM64; mode = cs.MODE_ARM; } else if (/arm/.test(m)) { arch = cs.ARCH_ARM; mode = cs.MODE_THUMB; } else { arch = cs.ARCH_X86; mode = PE.bits === 64 ? cs.MODE_64 : cs.MODE_32; }
      if (PE.dotnet) note = "This is a .NET program: its real code is .NET bytecode, so the native entry point is only a small stub. Use a .NET decompiler such as ILSpy or dnSpyEx in an isolated machine to read it.";
      off = rvaToOff(PE, PE.entryRva); addr = base + (PE.entryRva || 0);
    } else if (EL && EL.ok) {
      var em = String(EL.machine || "").toLowerCase(), dv = new DataView(buf.buffer), le = !/big|msb/i.test(String(EL.endian || "")), is64 = +EL.bits === 64, entry = parseInt(String(EL.entry || "0").replace(/^0x/i, ""), 16) || 0;
      if (/aarch64|arm64/.test(em)) { arch = cs.ARCH_ARM64; mode = cs.MODE_ARM; } else if (/arm/.test(em)) { arch = cs.ARCH_ARM; mode = cs.MODE_ARM; } else if (/mips/.test(em)) { arch = cs.ARCH_MIPS; mode = (is64 ? cs.MODE_MIPS64 : cs.MODE_MIPS32) + (le ? 0 : cs.MODE_BIG_ENDIAN); } else { arch = cs.ARCH_X86; mode = is64 ? cs.MODE_64 : cs.MODE_32; }
      var phoff = is64 ? Number(dv.getBigUint64(0x20, le)) : dv.getUint32(0x1c, le), phes = dv.getUint16(is64 ? 0x36 : 0x2a, le), phn = dv.getUint16(is64 ? 0x38 : 0x2c, le);
      for (var i = 0; i < phn; i++) { var p = phoff + i * phes; if (dv.getUint32(p, le) !== 1) continue; var po = is64 ? Number(dv.getBigUint64(p + 8, le)) : dv.getUint32(p + 4, le), pv = is64 ? Number(dv.getBigUint64(p + 16, le)) : dv.getUint32(p + 8, le), pf = is64 ? Number(dv.getBigUint64(p + 32, le)) : dv.getUint32(p + 16, le); if (entry >= pv && entry < pv + pf) { off = po + (entry - pv); break; } }
      addr = entry;
    }
    if (off < 0 || off >= buf.length) { o.innerHTML = '<p class="an-s">The entry point could not be located in the file (it may be packed or damaged).</p>'; return; }
    var d = new cs.Capstone(arch, mode), ins;
    try { ins = d.disasm(Array.from(buf.subarray(off, Math.min(buf.length, off + n * 15))), addr).slice(0, n); } finally { try { d.close(); } catch (e) {} }
    var fmt = function (a) { return "0x" + Number(a).toString(16).padStart(8, "0"); };
    o.innerHTML = (note ? '<p class="an-s">' + E(note) + "</p>" : "") + '<p class="an-s">' + ins.length + " instructions from the entry point at " + fmt(addr) + " (file offset 0x" + off.toString(16) + ').</p><div class="ip-pre" style="max-height:520px"><table class="ip-dis"><tbody>' + ins.map(function (x) {
      var bytes = Array.from(x.bytes || []).map(function (b) { return b.toString(16).padStart(2, "0"); }).join(" "), m = String(x.mnemonic || ""), cls = /^(call|bl|blx|jal)/.test(m) ? "cl" : "mn";
      return '<tr><td class="ad">' + fmt(x.address) + '</td><td class="by">' + E(bytes.slice(0, 44)) + '</td><td class="' + cls + '">' + E(m) + "</td><td>" + E(x.op_str || "") + "</td></tr>"; }).join("") + "</tbody></table></div>" +
      '<div class="ip-tools"><button class="an-btn g" type="button" id="ip-dis-dl">Download as text</button></div>';
    $("ip-dis-dl").onclick = function () { dl("disassembly-" + String(r.name || "sample").replace(/[^\w.-]+/g, "_") + ".txt", ins.map(function (x) { return fmt(x.address) + "  " + (x.mnemonic || "") + " " + (x.op_str || ""); }).join("\n"), "text/plain"); };
  }

  /* ---------- wiring ---------- */
  function init() {
    if (!document.querySelector(".an-tabs")) return setTimeout(init, 150);
    addTabs();
    document.querySelector(".an-tabs").addEventListener("click", function (e) { var b = e.target.closest("button[data-t]"); if (!b) return; var t = b.dataset.t; if (TABS.some(function (x) { return x[0] === t; })) { e.stopImmediatePropagation(); showTab(t); } else { TABS.forEach(function (x) { var p = $("pn-" + x[0]), bb = $("tb-" + x[0]); if (p) p.hidden = true; if (bb) { bb.setAttribute("aria-selected", "false"); bb.tabIndex = -1; } }); } }, true);
    var em = $("ip-em-file"), emd = $("ip-em-drop");
    emd.onclick = function () { em.click(); }; emd.onkeydown = function (e) { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); em.click(); } };
    em.onchange = function () { var f = em.files[0]; if (f) f.text().then(function (t) { $("ip-em-txt").value = ""; emailAnalyze(t, f.name).catch(function (x) { $("ip-em-out").innerHTML = '<p class="an-s">Could not read that message: ' + E(x.message || x) + "</p>"; }); }); em.value = ""; };
    ["dragover", "drop"].forEach(function (t) { emd.addEventListener(t, function (e) { e.preventDefault(); e.stopPropagation(); if (t === "drop" && e.dataTransfer.files[0]) e.dataTransfer.files[0].text().then(function (x) { emailAnalyze(x, e.dataTransfer.files[0].name); }); }); });
    $("ip-em-go").onclick = function () { var t = $("ip-em-txt").value; if (t.trim()) emailAnalyze(t, "").catch(function (x) { $("ip-em-out").innerHTML = '<p class="an-s">Could not read that message: ' + E(x.message || x) + "</p>"; }); };
    $("ip-bk-go").onclick = function () { bulkRun().catch(function (x) { $("ip-bk-out").innerHTML = '<p class="an-s">' + E(x.message || x) + "</p>"; }); };
    var ex = $("ip-ex-file"), exd = $("ip-ex-drop");
    exd.onclick = function () { ex.click(); }; exd.onkeydown = function (e) { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); ex.click(); } };
    ex.onchange = function () { var f = ex.files[0]; if (f) f.text().then(function (t) { $("ip-ex-txt").value = t.length < 400000 ? t : ""; expRun(t); }); ex.value = ""; };
    ["dragover", "drop"].forEach(function (t) { exd.addEventListener(t, function (e) { e.preventDefault(); e.stopPropagation(); if (t === "drop" && e.dataTransfer.files[0]) e.dataTransfer.files[0].text().then(function (x) { expRun(x); }); }); });
    $("ip-ex-go").onclick = function () { var t = $("ip-ex-txt").value; if (t.trim()) expRun(t); };
    $("ip-cs-new").onclick = function () { var n = $("ip-cs-name").value.trim(); if (!n) { $("ip-cs-name").focus(); return; } var C = casesGet(); C.push({ id: "c" + Date.now().toString(36), name: n.slice(0, 60), saved: new Date().toISOString(), q: "", depth: 2, sel: [], links: [], tags: {}, notes: "", items: [] }); casesPut(C); $("ip-cs-name").value = ""; renderCases(); };
    $("ip-cs-imp").onchange = function () { var f = this.files[0]; if (!f) return; f.text().then(function (t) { try { var j = JSON.parse(t), add = Array.isArray(j) ? j : (j.cases || []); var C = casesGet(); add.forEach(function (c) { if (c && c.name) C.push(c); }); casesPut(C); renderCases(); } catch (e) { $("ip-cs-out").insertAdjacentHTML("afterbegin", '<p class="an-s">That file is not a cases export.</p>'); } }); this.value = ""; };
    var out = $("an-out"); if (out && window.MutationObserver) new MutationObserver(function () { clearTimeout(out.__ipT); out.__ipT = setTimeout(afterAnalysis, 60); }).observe(out, { childList: true });
    var fromHash = function (h) { var m = String(typeof h === "string" ? h : location.hash).match(/t=(email|bulk|exp|cases)\b/); if (m) showTab(m[1]); };
    setTimeout(function () { fromHash(INIT_HASH); }, 0); setTimeout(function () { fromHash(INIT_HASH); }, 300); window.addEventListener("hashchange", function () { fromHash(); });
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init); else init();
})();
