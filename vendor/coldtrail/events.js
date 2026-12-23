// Reads log exports and runs Sigma hunts on them, in the browser or in Node. Nothing leaves the machine.
import { stamp } from "./measure.js";
import { compile } from "./sigma.js";
import { Secrets } from "./clean.js";
import { isEvtx, readEvtx } from "./evtx.js";
export { compile };

// Names used by common products for the same thing, as Sigma calls it.
const ALIAS = {
  image: ["process.executable", "newprocessname", "folderpath", "new process name"],
  commandline: ["process.command_line", "processcommandline", "process command line", "command_line"],
  parentimage: ["process.parent.executable", "parentprocessname", "initiatingprocessfolderpath", "creator process name"],
  parentcommandline: ["process.parent.command_line", "initiatingprocesscommandline"],
  originalfilename: ["process.pe.original_file_name", "processversioninfooriginalfilename"],
  currentdirectory: ["process.working_directory"],
  eventid: ["event.code", "winlog.event_id", "eventcode", "event_id"],
  channel: ["winlog.channel", "logname"],
  provider_name: ["event.system.provider.#attributes.name", "winlog.provider_name", "providername", "sourcename"],
  targetobject: ["registry.path"],
  targetfilename: ["file.path"],
  queryname: ["dns.question.name"],
  destinationip: ["destination.ip", "destaddress"], destinationport: ["destination.port", "destport"], destinationhostname: ["destination.domain"],
  sourceip: ["source.ip"], sourceport: ["source.port"],
  scriptblocktext: ["powershell.file.script_block_text"],
  "cs-uri-query": ["csuriquery", "url.query", "uri_query"], "cs-uri-stem": ["csuristem", "url.path"], "c-uri": ["url.full", "url.original", "requesturl"], "c-useragent": ["user_agent.original", "useragent"], "cs-user-agent": ["cs(user-agent)", "csuseragent"],
  "sc-status": ["scstatus", "http.response.status_code"], "cs-method": ["csmethod", "http.request.method"], "cs-host": ["cshost", "url.domain"],
  parameters: ["operationproperties"],
  "gcp.audit.method_name": ["protopayload.methodname"], "gcp.audit.service_name": ["protopayload.servicename"],
};
const TIME = ["timegenerated", "timestamp", "@timestamp", "eventtime", "utctime", "event.system.timecreated.#attributes.systemtime", "creationtime", "systemtime", "timecreated", "createddatetime", "activitydatetime", "published", "requestreceivedtimestamp", "ts", "_time", "time", "datetime", "date"];
const HOST = ["computer", "devicename", "host.name", "hostname", "computername", "workstationname", "host", "recipientaccountid"];
const USER = ["event.who", "user", "accountname", "user.name", "subjectusername", "userprincipalname", "userid", "useridentity.arn", "targetusername", "username", "cs-username"];

const text = v => v && typeof v === "object" ? ("#text" in v ? v["#text"] : JSON.stringify(v)) : v;

/** Flat view of one event. Full paths win over last names, first value wins over later ones. */
export function flatten(e) {
  const full = new Map(), last = new Map();
  const put = (path, v) => {
    if (v === null || v === undefined || v === "") return;
    if (!full.has(path)) full.set(path, v);
    const l = path.slice(path.lastIndexOf(".") + 1);
    if (!last.has(l)) last.set(l, v);
    if (l.includes(" ")) { const j = l.replace(/ /g, ""); if (!last.has(j)) last.set(j, v); } // "New Value" is Sigma's NewValue
  };
  const walk = (o, path, depth) => {
    for (const k in o) {
      const v = o[k], p = (path ? path + "." : "") + k.toLowerCase();
      if (typeof v === "string" && depth < 6 && /^(auditdata|_raw|additionalfields)$/i.test(k) && v.trim()[0] === "{") {
        try { walk(JSON.parse(v), path, depth + 1); continue; } catch { /* keep as text */ }
      }
      if (Array.isArray(v)) {
        const named = v.filter(x => x && typeof x === "object" && (x["@Name"] || x.Name || x["#attributes"]?.Name) && ("#text" in x));
        if (named.length) for (const x of named) put(`${path ? path + "." : ""}${String(x["@Name"] || x.Name || x["#attributes"].Name).toLowerCase()}`, x["#text"]);
        else put(p, v.every(x => typeof x !== "object") ? v.join(" ") : JSON.stringify(v));
      } else if (v && typeof v === "object" && depth < 6) {
        if ("#text" in v) put(p, v["#text"]);
        walk(v, p, depth + 1);
      } else put(p, text(v));
    }
  };
  walk(e && typeof e.result === "object" && e.result ? e.result : e && typeof e._source === "object" && e._source ? e._source : e, "", 0);
  const find = n => {
    if (full.has(n)) return full.get(n);
    for (const a of ALIAS[n] || []) { if (full.has(a)) return full.get(a); if (!a.includes(".") && last.has(a)) return last.get(a); }
    return last.get(n);
  };
  const lows = new Map(); let all = null, t;
  const pick = list => { for (const n of list) { const v = full.get(n) ?? last.get(n); if (v !== undefined) return String(v); } return ""; };
  return {
    entries: full,
    get: name => find(name.toLowerCase()),
    low: n => { if (lows.has(n)) return lows.get(n); const v = find(n), s = v === undefined ? undefined : String(v).toLowerCase(); lows.set(n, s); return s; },
    raw: n => { const v = find(n); return v === undefined ? undefined : String(v); },
    words: () => all ??= [...full.values()].join("\n").toLowerCase(),
    get time() { if (t === undefined) { t = null; for (const n of TIME) { const v = full.get(n) ?? last.get(n); if (v !== undefined && (t = stamp(String(v))) !== null) break; } } return t; },
    get host() { return pick(HOST); }, get user() { return pick(USER); },
  };
}

// Sysmon event numbers and Windows log names, as in Sigma's own mappings.
const SYSMON = { 1: ["process_creation"], 2: ["file_change"], 3: ["network_connection"], 5: ["process_termination"], 4: ["sysmon_status"], 16: ["sysmon_status"], 6: ["driver_load"], 7: ["image_load"], 8: ["create_remote_thread"], 9: ["raw_access_thread"], 10: ["process_access"], 11: ["file_event"], 12: ["registry_add", "registry_delete", "registry_event"], 13: ["registry_set", "registry_event"], 14: ["registry_rename", "registry_event"], 15: ["create_stream_hash"], 17: ["pipe_created"], 18: ["pipe_created"], 19: ["wmi_event"], 20: ["wmi_event"], 21: ["wmi_event"], 22: ["dns_query"], 23: ["file_delete"], 24: ["clipboard_capture"], 25: ["process_tampering"], 26: ["file_delete"], 27: ["file_block_executable"], 28: ["file_block_shredding"], 29: ["file_executable_detected"], 255: ["sysmon_error"] };
const CHANNELS = {
  "security": "security", "application": "application", "system": "system", "microsoft-windows-sysmon/operational": "sysmon", "microsoft-windows-powershell/operational": "powershell", "powershellcore/operational": "powershell", "windows powershell": "powershell-classic",
  "microsoft-windows-taskscheduler/operational": "taskscheduler", "microsoft-windows-wmi-activity/operational": "wmi", "dns server": "dns-server", "microsoft-windows-dns-server/audit": "dns-server-audit", "microsoft-windows-dns-server/analytical": "dns-server-analytic", "microsoft-windows-driverframeworks-usermode/operational": "driver-framework", "microsoft-windows-ntlm/operational": "ntlm", "microsoft-windows-dhcp-server/operational": "dhcp", "msexchange management": "msexchange-management",
  "microsoft-windows-applocker/msi and script": "applocker", "microsoft-windows-applocker/exe and dll": "applocker", "microsoft-windows-applocker/packaged app-deployment": "applocker", "microsoft-windows-applocker/packaged app-execution": "applocker", "microsoft-windows-printservice/admin": "printservice-admin", "microsoft-windows-printservice/operational": "printservice-operational", "microsoft-windows-codeintegrity/operational": "codeintegrity-operational", "microsoft-windows-smbclient/security": "smbclient-security", "microsoft-windows-smbclient/connectivity": "smbclient-connectivity", "microsoft-windows-smbserver/connectivity": "smbserver-connectivity",
  "microsoft-windows-windows firewall with advanced security/firewall": "firewall-as", "microsoft-windows-bits-client/operational": "bits-client", "microsoft-windows-windows defender/operational": "windefend", "microsoft-windows-terminalservices-localsessionmanager/operational": "terminalservices-localsessionmanager", "microsoft-servicebus-client": "microsoft-servicebus-client", "microsoft-windows-ldap-client/debug": "ldap", "microsoft-windows-security-mitigations/kernel mode": "security-mitigations", "microsoft-windows-security-mitigations/user mode": "security-mitigations", "microsoft-windows-diagnosis-scripted/operational": "diagnosis-scripted", "microsoft-windows-shell-core/operational": "shell-core", "openssh/operational": "openssh", "microsoft-windows-bitlocker/bitlocker management": "bitlocker", "microsoft-windows-vhdmp/operational": "vhdmp", "microsoft-windows-appxdeploymentserver/operational": "appxdeployment-server", "microsoft-windows-lsa/operational": "lsa-server", "microsoft-windows-appxpackaging/operational": "appxpackaging-om", "microsoft-windows-dns client events/operational": "dns-client", "microsoft-windows-dns-client/operational": "dns-client", "microsoft-windows-appmodel-runtime/admin": "appmodel-runtime", "microsoft-windows-capi2/operational": "capi2", "microsoft-windows-certificateservicesclient-lifecycle-system/operational": "certificateservicesclient-lifecycle-system", "microsoft-iis-configuration/operational": "iis-configuration", "microsoft-windows-hyper-v-worker": "hyper-v-worker", "microsoft-windows-kernel-shimengine/operational": "kernel-shimengine", "microsoft-windows-kernel-eventtracing/admin": "kernel-event-tracing",
};

/** Which kinds of log an event belongs to, as product/category or product/service. Decides whether a rule could have seen it at all. */
export function kinds(f) {
  const has = n => f.get(n) !== undefined, id = f.get("EventID"), ch = String(f.get("Channel") ?? "").toLowerCase(), img = f.get("Image"), out = [];
  const unix = String(img ?? "").startsWith("/"), os = /mac|darwin/i.test(String(f.get("host.os.type") ?? f.get("OSPlatform") ?? "")) ? "macos" : "linux";
  // offmap: refused actions, approvals and code found in memory. See docs/METHOD.md.
  if (f.get("alert") === "blocked" && has("why") && has("target")) return ["offmap/agent"];
  if (f.get("tool") === "offmap" && has("verdict")) return ["offmap/finding"];
  if (has("event.did") && has("hash") && has("event.who")) return ["offmap/history"];
  if (id !== undefined && !Number.isNaN(+id)) {
    const n = +id, svc = CHANNELS[ch];
    if (svc) out.push(`windows/${svc}`); else if (!ch && n >= 1000 && !has("ActionType")) out.push("windows/security");
    if (svc === "sysmon" || ch.includes("sysmon") || !ch && n < 256 && (img !== undefined || has("UtcTime"))) for (const c of SYSMON[n] || []) out.push(`${unix ? os : "windows"}/${c}`);
    else if (n === 4688 && (!ch || svc === "security")) out.push("windows/process_creation");
    else if (n === 5156 && svc === "security") out.push("windows/network_connection");
    else if (svc === "powershell") { if (n === 4104) out.push("windows/ps_script"); if (n === 4103) out.push("windows/ps_module"); }
    else if (svc === "powershell-classic") { if (n === 400) out.push("windows/ps_classic_start"); if (n === 600) out.push("windows/ps_classic_provider_start"); }
    if (out.length) { if (out[0].startsWith("windows/")) out.push("windows/"); return out; }
  }
  const action = f.get("ActionType");
  if (img !== undefined && (action === undefined || /^Process(Created|Creation)$/i.test(action)) || f.get("CommandLine") !== undefined && id === undefined && action === undefined) out.push(`${unix ? os : "windows"}/process_creation`);
  if (has("eventName") && has("eventSource")) { if (/securitycompliancecenter/i.test(f.get("eventSource"))) out.push("m365/threat_management"); else if (/amazonaws/i.test(f.get("eventSource"))) out.push("aws/cloudtrail"); }
  if (has("ResultType") && has("UserPrincipalName")) out.push("azure/signinlogs");
  else if (has("riskEventType")) out.push("azure/riskdetection", "azure/pim");
  else if (has("OperationName")) out.push(/^microsoft\./i.test(String(f.get("OperationName"))) ? "azure/activitylogs" : "azure/auditlogs");
  if (has("Operation") && !has("OperationName")) { out.push("m365/audit"); if (/exchange|^$/i.test(String(f.get("Workload") ?? f.get("OfficeWorkload") ?? ""))) out.push("m365/exchange"); }
  if (has("protoPayload.methodName")) out.push("gcp/gcp.audit");
  if (has("eventType") && (has("displayMessage") || has("actor.alternateId"))) out.push("okta/okta");
  if (has("verb") && has("objectRef.resource")) out.push("kubernetes/audit", "kubernetes/application");
  if (has("action") && has("actor") && (has("org") || has("business"))) out.push("github/audit");
  if (has("_path")) out.push(`zeek/${f.get("_path")}`);
  if (has("c-uri")) out.push("/proxy");
  if (has("cs-uri-query") || has("cs-uri-stem")) out.push("/webserver");
  if (has("_auditd")) out.push("linux/auditd");
  if (has("_syslog")) { const p = String(f.get("program") ?? ""); out.push("linux/", "linux/syslog"); if (/^(sshd|sudo|su|login|useradd|usermod|groupadd|passwd)/.test(p)) out.push("linux/auth"); if (/^sshd/.test(p)) out.push("linux/sshd"); if (/^sudo/.test(p)) out.push("linux/sudo"); if (/^cron/i.test(p)) out.push("linux/cron"); }
  return out;
}

function csv(s) {
  const rows = []; let row = [], cell = "", q = false;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (q) { if (c === '"') { if (s[i + 1] === '"') { cell += '"'; i++; } else q = false; } else cell += c; }
    else if (c === '"' && cell === "") q = true;
    else if (c === ",") { row.push(cell); cell = ""; }
    else if (c === "\n") { row.push(cell.replace(/\r$/, "")); rows.push(row); row = []; cell = ""; }
    else cell += c;
  }
  if (cell || row.length) { row.push(cell); rows.push(row); }
  return rows;
}
const ACCESS = /^(\S+) \S+ (\S+) \[([^\]]+)\] "(\S+) (\S+)[^"]*" (\d{3})/;

/** Parse JSON, JSON lines, CSV, IIS or Apache-style text. Returns { events, skipped, format }. */
export function parse(raw) {
  const s = raw.replace(/^\uFEFF/, ""), start = s.trimStart();
  if (!start) return { events: [], skipped: 0, format: "empty" };
  const objs = a => a.filter(x => x && typeof x === "object" && !Array.isArray(x));
  if (start[0] === "[" || start[0] === "{") {
    try {
      const j = JSON.parse(start), a = Array.isArray(j) ? j : j.Records || j.records || j.value || j.events || j.hits?.hits || [j];
      if (Array.isArray(a)) return { events: objs(a), skipped: a.length - objs(a).length, format: "JSON" };
    } catch { /* not one document, so try one per line */ }
    let skipped = 0; const events = [];
    for (const l of s.split("\n")) { if (!l.trim()) continue; try { const o = JSON.parse(l); if (o && typeof o === "object" && !Array.isArray(o)) events.push(o); else skipped++; } catch { skipped++; } }
    if (events.length) return { events, skipped, format: "JSON lines" };
    // Several documents, each spread over many lines.
    let depth = 0, from = 0, str = false; skipped = 0;
    for (let i = 0; i < s.length; i++) {
      const c = s[i];
      if (str) { if (c === "\\") i++; else if (c === '"') str = false; continue; }
      if (c === '"') str = true;
      else if (c === "{") { if (!depth++) from = i; }
      else if (c === "}" && depth && !--depth) { try { events.push(JSON.parse(s.slice(from, i + 1))); } catch { skipped++; } }
    }
    if (events.length) return { events, skipped, format: "JSON" };
  }
  const lines = s.split(/\r?\n/);
  if (lines.some(l => l.startsWith("#Fields:"))) {
    let names = []; const events = []; let skipped = 0;
    for (const l of lines) {
      if (l.startsWith("#Fields:")) names = l.slice(8).trim().split(/\s+/);
      else if (l && l[0] !== "#") { const v = l.split(" "); if (v.length !== names.length) { skipped++; continue; } const o = Object.fromEntries(names.map((n, i) => [n, v[i] === "-" ? "" : v[i].replace(/\+/g, " ")])); if (o.date && o.time) { o.timestamp = `${o.date}T${o.time}Z`; delete o.date; delete o.time; } events.push(o); }
    }
    return { events, skipped, format: "IIS" };
  }
  if (ACCESS.test(lines.find(l => l.trim()) || "")) {
    const events = []; let skipped = 0;
    for (const l of lines) {
      if (!l.trim()) continue; const m = ACCESS.exec(l); if (!m) { skipped++; continue; }
      events.push({ timestamp: m[3], "c-ip": m[1], "cs-username": m[2] === "-" ? "" : m[2], "cs-method": m[4], "cs-uri-stem": m[5].split("?")[0], "cs-uri-query": m[5], "sc-status": m[6] });
    }
    return { events, skipped, format: "web access log" };
  }
  const first = lines.filter(l => l.trim()).slice(0, 5);
  if (first.length && first.every(l => /^type=\S+ msg=audit\(/.test(l))) {
    const events = []; let skipped = 0;
    for (const l of lines) {
      if (!l.trim()) continue; const m = /^type=(\S+) msg=audit\((\d+)\.\d+:(\d+)\):(.*)$/.exec(l); if (!m) { skipped++; continue; }
      const o = { _auditd: 1, type: m[1], timestamp: m[2], serial: m[3] };
      for (const x of m[4].matchAll(/([\w-]+)=("([^"]*)"|'([^']*)'|\S+)/g)) o[x[1]] ??= x[3] ?? x[4] ?? x[2];
      events.push(o);
    }
    return { events, skipped, format: "auditd" };
  }
  const SYS = /^(?:<\d+>)?(?:\d )?([A-Z][a-z]{2} +\d+ \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+) (\S+) ([\w.\/@-]+)(?:\[\d+\])?:? (.*)$/;
  if (first.length && first.every(l => SYS.test(l))) {
    const events = []; let skipped = 0;
    for (const l of lines) { if (!l.trim()) continue; const m = SYS.exec(l); if (!m) { skipped++; continue; } events.push({ _syslog: 1, timestamp: m[1], host: m[2], program: m[3], message: m[4] }); }
    return { events, skipped, format: "syslog" };
  }
  const rows = csv(s), head = rows.shift() || [];
  if (head.length < 2 || !rows.length) return { events: [], skipped: rows.length + 1, format: "unknown" };
  let skipped = 0; const events = [];
  for (const r of rows) { if (r.length !== head.length) { if (r.length > 1 || r[0]) skipped++; continue; } events.push(Object.fromEntries(head.map((h, i) => [h.trim(), r[i]]))); }
  return { events, skipped, format: "CSV" };
}

/** A file's bytes, unpacked if it's .gz. Files that are added to over time hold several .gz pieces in a row, and browsers stop after one, so each is unpacked alone. */
export async function unpack(b) {
  if (b[0] !== 0x1f || b[1] !== 0x8b) return b;
  const one = async x => new Uint8Array(await new Response(new Blob([x]).stream().pipeThrough(new DecompressionStream("gzip"))).arrayBuffer());
  const at = []; for (let i = 0; i + 10 < b.length; i++) if (b[i] === 0x1f && b[i + 1] === 0x8b && b[i + 2] === 8 && b[i + 3] < 32) at.push(i); at.push(b.length);
  const out = []; let i = 0;
  while (at[i] < b.length) {
    let j = i + 1, piece = null; // a piece ends where the next begins, unless those bytes only look like a beginning
    for (; j < at.length && j < i + 20; j++) { try { piece = await one(b.subarray(at[i], at[j])); break; } catch { /* try a later end */ } }
    if (!piece) throw new Error("The .gz file is damaged"); out.push(piece); i = j;
  }
  const all = new Uint8Array(out.reduce((n, x) => n + x.length, 0)); let n = 0; for (const x of out) { all.set(x, n); n += x.length; } return all;
}
/** Parse a file's bytes: a Windows .evtx log, or text in UTF-8 or UTF-16. */
export function parseBytes(b) {
  if (isEvtx(b)) { const events = []; let skipped = 0; for (const c of readEvtx(b)) { for (const e of c.events) events.push(e); skipped += c.skipped; } return { events, skipped, format: "Windows event log" }; }
  return parse(new TextDecoder(b[0] === 0xff && b[1] === 0xfe ? "utf-16le" : b[0] === 0xfe && b[1] === 0xff ? "utf-16be" : "utf-8").decode(b));
}

const DETAIL = ["why", "CommandLine", "ScriptBlockText", "TargetObject", "TargetImage", "TargetFilename", "ImageLoaded", "PipeName", "QueryName", "DestinationHostname", "DestinationIp", "c-uri", "cs-uri-query", "eventName", "OperationName", "Operation", "ObjectName", "ServiceName", "TargetUserName", "Payload", "ResultType", "LogonType", "Image", "message", "event.what", "event.target", "summary", "EventID"];
export const sourceKey = s => `${s.product || ""}/${s.category || s.service || ""}`;
const KEEP = 200;

/**
 * Runs rules over events in batches. For each rule:
 *   seen   events of the right kind for it. Zero means the rule proves nothing.
 *   able   false if those events never held a field it needs, so it could not have matched.
 */
export class Runner {
  constructor(hunts, indicators = null, patterns = null) {
    this.patterns = patterns; this.secrets = new Secrets();
    this.ioc = indicators;
    this.by = new Map(); this.has = new Map(); this.kinds = new Map(); this.undated = 0; this.unknown = 0; this.total = 0; this.refused = [];
    this.res = [];
    for (const h of hunts) {
      const k = sourceKey(h.source); let c;
      try { c = compile(h.detection); } catch (e) { this.refused.push({ id: h.id, why: e.message }); continue; }
      const r = { id: h.id, seen: 0, count: 0, hits: [], first: null, last: null, hosts: null, able: true, k, c };
      this.res.push(r); if (!this.by.has(k)) this.by.set(k, []); this.by.get(k).push(r);
      if (!this.has.has(k)) this.has.set(k, new Map());
      for (const n of c.fields) this.has.get(k).set(n, false);
    }
  }
  add(events) {
    for (const e of events) {
      const f = flatten(e), ks = kinds(f); this.total++; this.secrets.add(f); this.ioc?.add(f); this.patterns?.add(f, ks);
      let read = false;
      for (const k of ks) {
        const rules = this.by.get(k); if (!rules) continue; read = true;
        let g = this.kinds.get(k); if (!g) this.kinds.set(k, g = { seen: 0, first: null, last: null, hosts: new Set() });
        g.seen++; const t = f.time; if (t !== null) { if (g.first === null || t < g.first) g.first = t; if (g.last === null || t > g.last) g.last = t; }
        if (g.hosts.size < 5000) { const h = f.host; if (h) g.hosts.add(h.toLowerCase()); }
        const has = this.has.get(k); for (const [n, yes] of has) if (!yes && f.low(n) !== undefined) has.set(n, true);
        for (const r of rules) if (r.c.test(f)) {
          r.count++;
          if (r.hits.length < KEEP) { let what = k.startsWith("offmap/") && f.get("target") !== undefined ? `${f.get("action") ?? f.get("did") ?? ""} ${f.get("target")}: `.trimStart() : ""; for (const n of DETAIL) { const v = f.get(n); if (v !== undefined) { what += this.secrets.cleaner.value(n, String(v)).slice(0, 400); break; } } r.hits.push({ time: t, host: f.host, user: f.user, what }); }
        }
      }
      if (!read) this.unknown++; else if (f.time === null) this.undated++;
    }
  }
  // A listed link can carry someone's password in it.
  #ioc() { const o = this.ioc?.finish(); if (o) for (const h of o.hits) h.value = this.secrets.cleaner.text(h.value); return o ?? null; }
  finish() {
    const results = this.res.map(({ c, k, ...r }) => {
      const g = this.kinds.get(k), has = this.has.get(k);
      return g ? { ...r, seen: g.seen, first: g.first, last: g.last, hosts: g.hosts.size, able: r.count > 0 || c.can(n => has.get(n)), missing: c.fields.filter(n => !has.get(n)) } : { ...r, hosts: 0, missing: [] };
    });
    return { results, undated: this.undated, unknown: this.unknown, total: this.total, refused: this.refused, ioc: this.#ioc(), patterns: this.patterns?.finish() ?? null, secrets: this.secrets.finish() };
  }
}

export function runHunts(events, hunts, indicators, patterns) { const r = new Runner(hunts, indicators, patterns); r.add(events); return r.finish(); }
