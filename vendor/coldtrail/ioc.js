// Checks log events against published indicators and says how much each match is worth. Nothing leaves the machine.
const bytes = s => typeof Buffer !== "undefined" ? new Uint8Array(Buffer.from(s, "base64")) : Uint8Array.from(atob(s), c => c.charCodeAt(0));

/** Lookup in a packed table: sorted big-endian keys, each with a 3-byte group number. */
function table({ n, k, g }, width) {
  const keys = bytes(k), groups = g ? bytes(g) : null;
  const at = i => { let v = 0; for (let j = 0; j < width; j++) v = v * 256 + keys[i * width + j]; return v; };
  return v => {
    let a = 0, b = n - 1;
    while (a <= b) { const m = (a + b) >> 1, x = at(m); if (x === v) return groups ? groups[m * 3] * 65536 + groups[m * 3 + 1] * 256 + groups[m * 3 + 2] : 0; if (x < v) a = m + 1; else b = m - 1; }
    return -1;
  };
}

/** cyrb53 cut to 48 bits, the same as in tools/build_ioc.py. */
export function hash48(s) {
  let a = 0xdeadbeef, b = 0x41c6ce57;
  for (let i = 0; i < s.length; i++) { const c = s.charCodeAt(i); a = Math.imul(a ^ c, 2654435761); b = Math.imul(b ^ c, 1597334677); }
  a = Math.imul(a ^ (a >>> 16), 2246822507); a ^= Math.imul(b ^ (b >>> 13), 3266489909);
  b = Math.imul(b ^ (b >>> 16), 2246822507); b ^= Math.imul(a ^ (a >>> 13), 3266489909);
  return (b & 0xffff) * 4294967296 + (a >>> 0);
}
/** A link as it is compared: no scheme, no capitals, no slash at the end. */
export const link = u => u.toLowerCase().replace(/^[a-z]+:\/\//, "").replace(/\/+$/, "");

const DAY = 86400000;
const IP = /(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.]*\d)/g, HEX = /(?<![0-9a-f])(?:[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})(?![0-9a-f])/g;
const NAME = /(?<![a-z0-9_.@\\-])(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z]{2,24}(?![a-z0-9_-])/g, URL_ = /\b(?:https?|ftp):\/\/[^\s"'<>|]+/g;
// Which way the traffic went, judged by the field's name. Outbound to a bad address means far more than a scan coming in.
const OUT = /dest|dst|remote|target$|query|answer|c-uri|url|domain|resp_h|commandline|command_line|scriptblock|message/, IN = /sourceip|source\.ip|src|client|c-ip|caller|callingip|ipaddress|orig_h|sourceaddress/;
const FILE = /\.(exe|dll|sys|ps1|psm1|psd1|bat|cmd|vbs|js|json|xml|txt|log|dat|tmp|ini|cfg|conf|zip|cab|msi|evtx|dmp|etl|lnk|doc|docx|xls|xlsx|pdf|png|html?|php|aspx?|jsp|py|sh|so|service|config|mui|pf|db|csv|ocx|cpl|scr|local|internal|lan)$/;
const VERSION = /version|assembly|build/;
const yes = (f, n, re) => re.test(String(f.get(n) ?? ""));

/** True if the event is a sign-in that worked. */
export const signedIn = f => yes(f, "EventID", /^4624$/) || yes(f, "ResultType", /^0$/) && f.get("UserPrincipalName") !== undefined || yes(f, "eventName", /^ConsoleLogin$/) && yes(f, "responseElements.ConsoleLogin", /success/i)
  || yes(f, "eventType", /^user\.session\.start$/) && yes(f, "outcome.result", /success/i) || yes(f, "program", /^sshd/) && yes(f, "message", /^Accepted /);
const stopped = f => yes(f, "alert", /^blocked$/) || yes(f, "action", /^(block|deny|drop|reject|reset)/i) || yes(f, "DeviceAction", /block|deny|drop/i);

export const TIERS = { act: "Look now", check: "Worth checking", weak: "Probably noise" };

/**
 * How much one match is worth, and why. Files are exact. Addresses and names change hands, so age counts,
 * and an address on an attacker list that merely knocked is ordinary internet noise.
 */
export function weigh(kind, g, { way, time, login, blocked }, now = Date.now()) {
  const [, actor, , family, , , day, flagged, role] = g, age = day ? Math.round((time ?? now) / DAY - day) : null;
  const old = age === null ? "The source gives no date" : age > 365 ? `Last reported ${Math.round(age / 365)} year${age >= 548 ? "s" : ""} before this event` : null;
  if (kind === "file") return flagged ? ["weak", "On a list of common harmless files"] : ["act", "An exact match for a file reported as malicious"];
  if (flagged === 2) return ["weak", "Looks like a version number, not an address"];
  if (role === "phish-old") return ["check", "This link was on the phishing list earlier, and has since left it"];
  if (role === "phish" && !flagged) return kind === "url" ? ["act", "An exact match for a reported phishing link"] : ["check", blocked ? "On a list of active phishing sites, and it was blocked" : "On a list of active phishing sites"];
  if (flagged) return ["weak", kind === "ip" ? "A shared cloud, CDN or well-known address, so others use it too" : "A popular or well-known site, so visits are usually normal"];
  if (kind === "tls") return ["weak", "Ordinary software can share this TLS fingerprint"];
  if (kind === "cert") return old ? ["check", `${old}, for a command server's certificate`] : ["act", "Certificate of a known command server"];
  if (login) return ["act", role === "list" ? "A successful sign-in from an address known for attacks" : "A successful sign-in from a reported address"];
  if (kind === "ip") {
    if (blocked && way !== "in") return ["check", "Contact was attempted and blocked. Find out what tried"];
    if (role === "list") return way === "out" ? ["check", "Your side contacted an address known for attacks"] : ["weak", "Known for attacks, but it only reached you. Public servers see this all day"];
    if (way === "in") return old ? ["weak", `${old}, and addresses change hands`] : ["check", "A reported address reached you"];
    if (role === "story") return ["check", "Named in a threat story. Check whether the address is shared"];
    return old ? ["check", `${old}, and addresses change hands`] : ["act", `Contact with a reported ${family || actor ? "attacker" : "malicious"} address`];
  }
  if (blocked) return ["check", "Contact was attempted and blocked. Find out what tried"];
  return old ? ["check", `${old}, and the name may have a new owner`] : ["act", "Contact with a reported malicious site"];
}
const RANK = { act: 0, check: 1, weak: 2 };

export class Indicators {
  constructor(data, miners = null, now = Date.now()) {
    this.groups = data.groups.slice(); this.now = now; this.built = data.built; this.total = data.total;
    this.ip = table(data.ip, 4);
    for (const k of ["md5", "sha1", "sha256", "ssl_sha1", "ja3"]) this[k] = table(data[k], 6);
    const list = d => { const m = new Map(); d.k.split("\n").forEach((k, i) => m.set(k, d.g[i])); return m; };
    this.name = list(data.name); this.url = list(data.url);
    if (miners) this.useMiners(miners); else this.miner = null;
    this.phish = null; this.own = null; this.nets = []; this.skippedPhish = 0;
    this.cache = new Map(); this.found = new Map(); this.asked = { ip: new Set(), name: new Set(), file: new Set() }; this.skippedMiners = 0;
  }
  useMiners(m) { this.miner = table(m, 6); this.minerGroup = this.groups.push(m.group) - 1; }
  usePhish(p) {
    const t = k => table(p[k], 6), g = [p.ok, p.weak, p.old].map(x => this.groups.push(x) - 1), [a, b, c, d, e] = ["name", "nameWeak", "link", "linkWeak", "linkOld"].map(t);
    this.phish = { name: h => a(h) >= 0 ? g[0] : b(h) >= 0 ? g[1] : -1, link: h => c(h) >= 0 ? g[0] : e(h) >= 0 ? g[2] : d(h) >= 0 ? g[1] : -1 }; this.total += p.total;
  }
  /** Add someone's own list, as read by readList. It lives only in this object. */
  useList(list) {
    this.own ??= new Map(); const seen = new Map();
    for (const x of list) {
      const key = [x.source, x.family, x.label, x.day, x.role].join("\n"); let g = seen.get(key);
      if (g === undefined) seen.set(key, g = this.groups.push([x.source, "", "", x.family, x.label, "", x.day, 0, x.role]) - 1);
      if (x.net) this.nets.push([...x.net, g]); else this.own.set(x.value, g);
    }
    this.total += list.length;
  }
  scan(v) {
    const hits = [], mine = x => this.own?.get(x) ?? -1;
    if (v.length < 4 || v.length < 32 && !v.includes(".")) return hits;
    for (const [m] of v.matchAll(HEX)) {
      const p = parseInt(m.slice(0, 12), 16); this.asked.file.add(m);
      let kind = "file", g = mine(m); if (g < 0) g = this[{ 32: "md5", 40: "sha1", 64: "sha256" }[m.length]](p);
      if (g < 0 && m.length === 40 && (g = this.ssl_sha1(p)) >= 0) kind = "cert";
      if (g < 0 && m.length === 32 && (g = this.ja3(p)) >= 0) kind = "tls";
      if (g < 0 && m.length === 64) { if (this.miner) { if (this.miner(p) >= 0) g = this.minerGroup; } else this.skippedMiners++; }
      if (g >= 0) hits.push([kind, m, g]);
    }
    for (const [m] of v.matchAll(IP)) {
      const o = m.split(".").map(Number); if (o.some(x => x > 255) || o[0] === 10 || o[0] === 127 || o[0] === 0 || o[0] === 192 && o[1] === 168 || o[0] === 172 && o[1] > 15 && o[1] < 32) continue;
      this.asked.ip.add(m); const n = ((o[0] * 256 + o[1]) * 256 + o[2]) * 256 + o[3]; let g = mine(m); if (g < 0) g = this.ip(n);
      if (g < 0) { const net = this.nets.find(([a, b]) => n >= a && n <= b); if (net) g = net[2]; }
      if (g >= 0) hits.push(["ip", m, g]);
    }
    const inUrl = new Set();
    if (v.includes("://")) for (const [m] of v.matchAll(URL_)) for (const u of new Set([m, m.replace(/[/.,;)\]]+$/, ""), m.replace(/[?#].*$/, "")])) { const k = link(u); let g = mine(k); if (g < 0) g = this.url.get(k) ?? (this.phish ? this.phish.link(hash48(k)) : -1); if (g >= 0) { hits.push(["url", u, g]); inUrl.add(k.split(/[/:]/)[0]); break; } }
    for (const [m] of v.matchAll(NAME)) {
      if (inUrl.has(m)) continue;
      if (!FILE.test(m)) this.asked.name.add(m);
      let got = -1;
      for (let d = m; d.includes(".") && got < 0; d = d.slice(d.indexOf(".") + 1)) { got = mine(d); if (got < 0) got = this.name.get(d) ?? -1; }
      // Phishing often sits on shared hosting, so that list has to name the site itself.
      if (got < 0 && this.phish) got = this.phish.name(hash48(m.replace(/^www\./, ""))); if (got < 0 && this.phish) got = this.phish.name(hash48(m)); if (!this.phish && !FILE.test(m)) this.skippedPhish++;
      if (got >= 0) hits.push(["name", m, got]);
    }
    return hits;
  }
  /** Check one flattened event. */
  add(f) {
    let login, blocked;
    for (const [path, raw] of f.entries) {
      if (typeof raw !== "string" || raw.length < 4) continue;
      const v = raw.toLowerCase(); let hits = this.cache.get(v);
      if (!hits) { hits = this.scan(v); if (this.cache.size > 200000) this.cache.clear(); if (v.length < 4000) this.cache.set(v, hits); }
      if (!hits.length || VERSION.test(path)) continue;
      login ??= signedIn(f); blocked ??= stopped(f);
      const way = IN.test(path) ? "in" : OUT.test(path) ? "out" : "";
      for (const [kind, value, g] of hits) {
        const t = f.time, [tier, why] = weigh(kind, this.groups[g], { way, time: t, login: login && way === "in", blocked }, this.now), key = kind + value;
        let r = this.found.get(key); if (!r) this.found.set(key, r = { kind, value, g, tier, why, count: 0, blocked: 0, first: null, last: null, hosts: new Set(), users: new Set(), event: null });
        if (RANK[tier] < RANK[r.tier]) { r.tier = tier; r.why = why; }
        if (r.event === f) continue; // the same event naming it twice is one event
        r.event = f; r.count++; if (blocked) r.blocked++;
        if (t !== null) { if (r.first === null || t < r.first) r.first = t; if (r.last === null || t > r.last) r.last = t; }
        if (r.hosts.size < 50 && f.host) r.hosts.add(f.host); if (r.users.size < 50 && f.user) r.users.add(f.user);
      }
    }
  }
  finish() {
    const hits = [...this.found.values()].map(({ g, event, hosts, users, ...r }) => { const [source, actor, actorId, family, label, url, day, , role] = this.groups[g]; return { ...r, hosts: [...hosts], users: [...users], source, actor, actorId, family, label, url, role, day }; })
      .sort((a, b) => RANK[a.tier] - RANK[b.tier] || b.count - a.count);
    return { hits, asked: { ip: this.asked.ip.size, name: this.asked.name.size, file: this.asked.file.size }, skippedMiners: this.skippedMiners, skippedPhish: this.skippedPhish, total: this.total, built: this.built };
  }
}

const LISTS = /^(cins|blocklistde|greensnow|et_comp|dshield|internetdb|ipsum|tor_exit|spamhaus_drop)$/;
const FEED = { threatfox: "abuse.ch ThreatFox", urlhaus: "abuse.ch URLhaus", bazaar: "abuse.ch MalwareBazaar", openphish: "OpenPhish", cins: "CINS Army", blocklistde: "blocklist.de", greensnow: "GreenSnow", et_comp: "Emerging Threats", dshield: "DShield", spamhaus_drop: "Spamhaus DROP", tor_exit: "Tor exit list", internetdb: "Several attacker lists", ipsum: "IPsum attacker list", phishdb: "Phishing.Database", feodo: "abuse.ch Feodo Tracker", sslbl: "abuse.ch SSL Blacklist" };
const dayOf = s => { const m = /^(\d{4})-(\d\d)-(\d\d)/.exec(String(s ?? "")); return m ? Math.floor(Date.UTC(+m[1], m[2] - 1, +m[3]) / DAY) : 0; };

/** One indicator in the form the matcher keys on, or null if the text isn't exactly one. */
export function shape(raw) {
  let v = String(raw).trim().toLowerCase().replace(/\[\.\]|\(\.\)|\[dot\]/g, ".").replace(/^hxxp/, "http").replace(/\[:\]/g, ":"); if (v.length > 2000) return null;
  const n = s => { const o = s.split(".").map(Number); return o.some(x => x > 255) ? null : ((o[0] * 256 + o[1]) * 256 + o[2]) * 256 + o[3]; };
  if (/^(https?|ftp):\/\/[^\s]+$/.test(v)) return { value: link(v) };
  if (/^([0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})$/.test(v)) return { value: v };
  const ip = /^(\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?$/.exec(v); if (ip) return n(ip[1]) === null ? null : { value: ip[1] };
  const net = /^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/.exec(v); if (net) { const a = n(net[1]), size = 2 ** (32 - net[2]); return a === null || +net[2] < 8 || +net[2] > 32 ? null : { value: v, net: [a - a % size, a - a % size + size - 1] }; }
  v = v.replace(/:\d+$/, "").replace(/\.$/, ""); return /^([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{1,23}$/.test(v) && !FILE.test(v) ? { value: v, name: true } : null;
}

/** Read a list of indicators: one per line, CSV, JSON lines (Argos's daily feed files work as they are) or a STIX bundle. */
export function readList(text, file) {
  const out = new Map(); let skipped = 0;
  const put = (raw, o = {}) => { const s = shape(raw); if (!s) return false; const day = o.day || 0, old = out.get(s.value); if (!old || day > old.day) out.set(s.value, { family: "", label: "", role: "", source: file, ...o, day, ...s }); return true; };
  const start = text.trimStart();
  if (start[0] === "{" && /"type"\s*:\s*"bundle"/.test(start.slice(0, 2000))) {
    for (const x of JSON.parse(start).objects || []) if (x.type === "indicator") for (const m of String(x.pattern).matchAll(/=\s*'([^']+)'/g)) put(m[1], { label: String(x.name || "").slice(0, 90), day: dayOf(x.valid_from) }) || skipped++;
    return { list: [...out.values()], skipped };
  }
  let head = null;
  for (const l of text.split(/\r?\n/)) {
    const s = l.trim(); if (!s || /^(#|;|\/\/)/.test(s)) continue;
    if (s[0] === "{") {
      let o; try { o = JSON.parse(s); } catch { skipped++; continue; }
      const feed = String(o.feed || ""), v = o.value ?? o.indicator ?? o.ioc ?? o.t; if (v === undefined) { skipped++; continue; }
      // Argos's feed files also hold news, filings and CVEs, whose titles can look like site names.
      const sh = shape(v); if (!sh || sh.name && o.value === undefined && o.t !== undefined && !/^(threatfox|phishdb)$/.test(feed)) { skipped++; continue; }
      put(v, { family: String(o.family && !/^(phishing|tor exit|-)$/.test(o.family) ? o.family : o.g || "").slice(0, 60), source: FEED[feed] || String(o.source || feed || file).slice(0, 60), role: LISTS.test(feed) ? "list" : "", label: feed === "openphish" || feed === "phishdb" ? "Phishing" : "", day: dayOf(o.first_seen || o.d || o.date || o._a) });
      continue;
    }
    const cells = s.split(/[,\t;]/).map(x => x.trim().replace(/^"|"$/g, ""));
    if (!head) { const i = cells.findIndex(c => /^(value|indicator|ioc|ip|domain|url|hash)$/i.test(c)); if (i >= 0 && cells.length > 1) { head = { v: i, f: cells.findIndex(c => /family|malware/i.test(c)), d: cells.findIndex(c => /last_seen|first_seen|date/i.test(c)) }; continue; } head = { v: -1 }; }
    if (head.v >= 0) put(cells[head.v] ?? "", { family: cells[head.f] || "", day: dayOf(cells[head.d]) }) || skipped++;
    else { let any = put(s); if (!any) for (const c of cells) if (put(c)) { any = true; break; } if (!any) skipped++; }
  }
  return { list: [...out.values()], skipped };
}
