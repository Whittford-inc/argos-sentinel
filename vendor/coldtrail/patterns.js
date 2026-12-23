// Attacks no single event shows: guessing, spraying, spreading, exploring, calling home and missing records.
// Each detector states its threshold, and reports how much it had to look at, so silence isn't mistaken for safety.

const MIN = 60000;
export const RULES = {
  guess:    { title: "Password guessing", why: "At least 10 failed sign-ins to one account from one place in 10 minutes.", t: ["T1110.001"], level: "medium", needs: "signins", normal: "A saved password that's out of date" },
  guessed:  { title: "Password guessing that worked", why: "At least 10 failures in 10 minutes, then a success from the same place within an hour.", t: ["T1110.001", "T1078"], level: "critical", needs: "signins", normal: "Someone who finally remembered their password" },
  spray:    { title: "One place trying many accounts", why: "One source failed on at least 10 different accounts within an hour, or 6 within two minutes.", t: ["T1110.003"], level: "high", needs: "signins", normal: "A shared gateway or proxy, where many people sign in from one address" },
  sprayed:  { title: "One place tried many accounts and got in", why: "One source failed on at least 10 accounts within an hour, or 6 within two minutes, and one of those accounts then signed in from there.", t: ["T1110.003", "T1078"], level: "critical", needs: "signins", normal: "A shared gateway or proxy" },
  spread:   { title: "One account reached many systems fast", why: "The same account signed in to at least 8 systems over the network within 30 minutes.", t: ["T1021", "T1078"], level: "medium", needs: "signins", normal: "Scanners, backup and management tools" },
  explore:  { title: "A burst of looking around", why: "At least 5 different discovery tools run by one account on one system within 5 minutes.", t: ["T1082", "T1016", "T1033", "T1087"], level: "high", needs: "programs", normal: "Inventory scripts and IT support" },
  beacon:   { title: "Calling out on a steady beat", why: "At least 12 connections to one outside address, evenly spaced over an hour or more.", t: ["T1071", "T1573"], level: "medium", needs: "connections", normal: "Update checks, monitoring and chat apps" },
  gap:      { title: "Records missing from a Windows log", why: "Windows numbers every record. This log skips some, though the rest run in order.", t: ["T1685.005", "T1070"], level: "high", needs: "records", normal: "An export that was filtered or joined from pieces" },
  restart:  { title: "A Windows log's numbering started over", why: "Later records have lower numbers, which is what clearing a log leaves behind.", t: ["T1685.005"], level: "high", needs: "records", normal: "A rebuilt or replaced system" },
};
export const NEEDS = { signins: "sign-ins", programs: "program starts", connections: "outside connections", records: "numbered Windows records" };

const TOOLS = { "whoami.exe": 1, "ipconfig.exe": 1, "systeminfo.exe": 1, "tasklist.exe": 1, "nltest.exe": 1, "quser.exe": 1, "query.exe": 1, "arp.exe": 1, "netstat.exe": 1, "hostname.exe": 1, "route.exe": 1, "dsquery.exe": 1, "nbtstat.exe": 1, "adfind.exe": 1, "qwinsta.exe": 1, "klist.exe": 1, "getmac.exe": 1, "driverquery.exe": 1,
  "net.exe": /\b(user|group|localgroup|view|accounts|share|session)\b/, "net1.exe": /\b(user|group|localgroup|view|accounts|share|session)\b/, "sc.exe": /\bquery/, "reg.exe": /\bquery\b/, "wmic.exe": /\b(get|list)\b/, "schtasks.exe": /\/query/, "nslookup.exe": /./ };
const inside = ip => /^(10\.|127\.|0\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|22[4-9]\.|23\d\.|255\.|::1$|fe80:|f[cd]|ff)/i.test(ip) || !ip;
const CAP = 500000;

/** A sign-in, whatever product logged it: { ok, user, src, host }, or null. */
function signin(f, ks) {
  const g = n => String(f.get(n) ?? "");
  if (ks.includes("windows/security")) {
    const id = +g("EventID"), ip4 = g("IpAddress").replace(/^::ffff:/i, "");
    // A domain controller sees Kerberos and NTLM checks instead. Only wrong passwords and unknown accounts count.
    if (id === 4771 || id === 4768 || id === 4776) { const u = g("TargetUserName"), st = g("Status").toLowerCase(); return u && !u.endsWith("$") && /^0x(0|18|6|c000006a|c0000064)$/.test(st) && (id !== 4771 || st !== "0x0") ? { ok: st === "0x0", user: u, src: ip4 || g("Workstation"), host: f.host } : null; }
    if (id !== 4624 && id !== 4625) return null;
    const user = g("TargetUserName"), type = +g("LogonType"); if (!user || user.endsWith("$") || /^(system|anonymous logon|local service|network service|dwm-\d+|umfd-\d+|-)$/i.test(user) || ![2, 3, 8, 10].includes(type)) return null;
    return { ok: id === 4624, user, src: ip4 && ip4 !== "-" ? ip4 : g("WorkstationName"), host: f.host, far: type === 3 || type === 10 };
  }
  // Entra codes that mean a wrong password or an unknown account. Other codes are policy prompts, not guesses.
  if (ks.includes("azure/signinlogs")) { const c = g("ResultType"); return c === "0" || ["50126", "50034", "50053", "50055", "50056"].includes(c) ? { ok: c === "0", user: g("UserPrincipalName"), src: g("IPAddress"), host: "" } : null; }
  if (ks.includes("okta/okta") && /^user\.(session\.start|authentication\.auth_via_mfa)$/.test(g("eventType"))) return { ok: /success/i.test(g("outcome.result")), user: g("actor.alternateId"), src: g("client.ipAddress"), host: "" };
  if (ks.includes("aws/cloudtrail") && g("eventName") === "ConsoleLogin") return { ok: /success/i.test(g("responseElements.ConsoleLogin")), user: g("userIdentity.userName") || g("userIdentity.arn"), src: g("sourceIPAddress"), host: "" };
  if (ks.includes("linux/sshd")) { const m = /^(Accepted|Failed) \S+ for (?:invalid user )?(\S+) from (\S+)/.exec(g("message")); return m && { ok: m[1] === "Accepted", user: m[2], src: m[3], host: f.host, far: true }; }
  return null;
}

/** First window of `span` ms in which `list` (sorted by t) meets `enough`. */
function window_(list, span, key, need) {
  const n = new Map(); let a = 0;
  for (let b = 0; b < list.length; b++) {
    n.set(list[b][key], (n.get(list[b][key]) || 0) + 1);
    while (list[b].t - list[a].t > span) { const k = list[a++][key], c = n.get(k) - 1; if (c) n.set(k, c); else n.delete(k); }
    if ((key === "one" ? b - a + 1 : n.size) >= need) return [a, b];
  }
  return null;
}
const groups = (list, key) => { const m = new Map(); for (const x of list) { const k = key(x); let l = m.get(k); if (!l) m.set(k, l = []); l.push(x); } return m; };
const median = a => { const s = [...a].sort((x, y) => x - y), h = s.length >> 1; return s.length % 2 ? s[h] : (s[h - 1] + s[h]) / 2; };

export class Patterns {
  constructor() { this.signins = []; this.programs = []; this.calls = new Map(); this.records = new Map(); this.n = { signins: 0, programs: 0, connections: 0, records: 0 }; this.full = false; }
  add(f, ks) {
    const t = f.time; if (t === null) return;
    const s = signin(f, ks); if (s && s.user) { this.n.signins++; if (this.signins.length < CAP) this.signins.push({ ...s, t, one: 1 }); else this.full = true; }
    if (ks.some(k => k.endsWith("/process_creation"))) {
      this.n.programs++; const img = String(f.get("Image") ?? "").toLowerCase().split(/[\\/]/).pop(), r = TOOLS[img];
      if (r && (r === 1 || r.test(String(f.get("CommandLine") ?? "").toLowerCase()))) { if (this.programs.length < CAP) this.programs.push({ t, tool: img === "net1.exe" ? "net.exe" : img, host: f.host, user: f.user }); else this.full = true; }
    }
    const ip = String(f.get("DestinationIp") ?? f.get("id.resp_h") ?? "");
    if (ip && !inside(ip)) {
      this.n.connections++; const src = f.host || String(f.get("SourceIp") ?? f.get("id.orig_h") ?? ""), img = String(f.get("Image") ?? ""), port = String(f.get("DestinationPort") ?? f.get("id.resp_p") ?? ""), k = [src, img, ip, port].join("\n");
      let c = this.calls.get(k); if (!c && this.calls.size < 200000) this.calls.set(k, c = []); if (c && c.length < 5000) c.push(t); else this.full = true;
    }
    const id = +(f.get("EventRecordID") ?? NaN), ch = f.get("Channel");
    if (id > 0 && ch) { this.n.records++; const k = `${f.host}\n${ch}`; let r = this.records.get(k); if (!r) this.records.set(k, r = []); if (r.length < CAP) r.push([id, t]); else this.full = true; }
  }
  finish() {
    const hits = [], hit = (id, o) => hits.push({ id, ...o }), byT = (a, b) => a.t - b.t;
    this.signins.sort(byT); this.programs.sort(byT);
    const known = this.signins.filter(s => s.src);
    const sprayers = new Set();
    for (const [src, l] of groups(known, s => s.src)) {
      const bad = l.filter(s => !s.ok), w = window_(bad, 60 * MIN, "user", 10) || window_(bad, 2 * MIN, "user", 6); if (!w) continue;
      sprayers.add(src); const tried = new Set(bad.map(s => s.user)), in_ = l.find(s => s.ok && s.t >= bad[w[0]].t && tried.has(s.user) && s.t - bad[w[1]].t < 24 * 60 * MIN);
      hit(in_ ? "sprayed" : "spray", { time: bad[w[0]].t, host: in_?.host || bad[0].host, user: in_?.user || "", what: `${src} failed on ${tried.size} accounts${in_ ? `, then signed in as ${in_.user}` : ""}` });
    }
    for (const [, l] of groups(known, s => `${s.user.toLowerCase()}\n${s.src}`)) {
      const bad = l.filter(s => !s.ok), w = window_(bad, 10 * MIN, "one", 10); if (!w) continue;
      const in_ = l.find(s => s.ok && s.t >= bad[w[1]].t && s.t - bad.filter(b => b.t <= s.t).at(-1).t < 60 * MIN);
      if (sprayers.has(l[0].src) && !in_) continue; // already told once
      hit(in_ ? "guessed" : "guess", { time: bad[w[0]].t, host: l[0].host, user: l[0].user, what: `${bad.length} failures from ${l[0].src}${in_ ? ", then a success" : ""}` });
    }
    for (const [, l] of groups(this.signins.filter(s => s.ok && s.far && s.host), s => s.user.toLowerCase())) {
      const w = window_(l, 30 * MIN, "host", 8); if (w) hit("spread", { time: l[w[0]].t, host: l[w[0]].host, user: l[0].user, what: `${new Set(l.slice(w[0], w[1] + 1).map(s => s.host)).size} systems in ${Math.max(1, Math.round((l[w[1]].t - l[w[0]].t) / MIN))} minutes` });
    }
    for (const [, l] of groups(this.programs, s => `${s.host}\n${s.user}`)) {
      const w = window_(l, 5 * MIN, "tool", 5); if (w) hit("explore", { time: l[w[0]].t, host: l[0].host, user: l[0].user, what: [...new Set(l.slice(w[0], w[1] + 1).map(s => s.tool))].join(", ") });
    }
    for (const [k, l] of this.calls) {
      if (l.length < 12) continue; l.sort((a, b) => a - b); if (l.at(-1) - l[0] < 60 * MIN) continue;
      const d = l.slice(1).map((t, i) => t - l[i]).filter(x => x > 1000); if (d.length < 11) continue;
      const m = median(d), off = median(d.map(x => Math.abs(x - m))); if (m < 20000 || off > m * 0.1) continue;
      // Even spacing for most of the time, not just a run of it.
      if (d.filter(x => Math.abs(x - m) < m * 0.25).length < d.length * 0.8) continue;
      const [src, img, ip, port] = k.split("\n"); hit("beacon", { time: l[0], host: src, user: "", what: `${ip}${port ? `:${port}` : ""} every ${m < 120000 ? `${Math.round(m / 1000)} seconds` : `${Math.round(m / MIN)} minutes`}, ${l.length} times${img ? `, by ${img}` : ""}` });
    }
    this.filtered = 0;
    for (const [k, l] of this.records) {
      const [host, ch] = k.split("\n"); if (l.length < 100) continue;
      l.sort((a, b) => a[1] - b[1] || a[0] - b[0]);
      // Numbering that falls a long way, and stays there, means the log was started again.
      let top = 0, cut = -1; for (let i = 0; i < l.length; i++) { if (l[i][0] > top) top = l[i][0]; else if (l[i][0] < top / 2 && top - l[i][0] > 100 && l.slice(i, i + 20).every(x => x[0] < top / 2)) { cut = i; break; } }
      if (cut > 0) { hit("restart", { time: l[cut][1], host, user: "", what: `${ch}: from record ${top.toLocaleString("en-US")} back to ${l[cut][0].toLocaleString("en-US")}` }); continue; }
      const ids = [...new Set(l.map(x => x[0]))].sort((a, b) => a - b), holes = []; for (let i = 1; i < ids.length; i++) if (ids[i] - ids[i - 1] > 1) holes.push([ids[i - 1], ids[i]]);
      if (!holes.length) continue;
      if (holes.length > Math.max(3, ids.length / 200)) { this.filtered++; continue; } // holes everywhere: a filtered export, so gaps mean nothing
      const at = new Map(l);
      for (const [a, b] of holes.slice(0, 5)) hit("gap", { time: at.get(a), host, user: "", what: `${ch}: ${(b - a - 1).toLocaleString("en-US")} records missing after ${a.toLocaleString("en-US")}` });
    }
    const L = ["critical", "high", "medium"];
    return { hits: hits.sort((a, b) => L.indexOf(RULES[a.id].level) - L.indexOf(RULES[b.id].level) || a.time - b.time), looked: this.n, filtered: this.filtered, full: this.full };
  }
}

/** Systems ordered by how many stages of an attack their serious matches touch. `items` are { host, t, title }. */
export function startHere(items, attack) {
  const m = new Map();
  for (const x of items) {
    if (!x.host) continue; const k = x.host.toLowerCase().split(".")[0]; let h = m.get(k); if (!h) m.set(k, h = { host: x.host, stages: new Set(), titles: new Set() });
    h.titles.add(x.title); for (const t of x.t) for (const s of attack.techniques[t] || []) h.stages.add(s);
  }
  return [...m.values()].map(h => ({ host: h.host, stages: [...h.stages], titles: [...h.titles] })).filter(h => h.titles.length > 1 && h.stages.length > 1).sort((a, b) => b.stages.length - a.stages.length || b.titles.length - a.titles.length);
}
