// Coldtrail's model. No dependencies, no network. Used by the web page, the command line and the tests.
// docs/METHOD.md explains every rule here in words.

export const DAY = 86400000;
export const day = d => Math.round(Date.parse(d + "T00:00:00Z") / DAY);

export const LOGS = {
  network:    { name: "Network traffic", eg: "Firewall, proxy, DNS, flow" },
  web:        { name: "Web server access", eg: "IIS, Apache, load balancer" },
  winsec:     { name: "Windows security events", eg: "Logons, file access" },
  endpoint:   { name: "Endpoint activity", eg: "EDR, Sysmon, PowerShell" },
  linux:      { name: "Linux audit", eg: "auditd, syslog" },
  identity:   { name: "Sign-ins", eg: "Entra ID, Okta" },
  mail:       { name: "Mailbox access", eg: "Exchange Online audit" },
  database:   { name: "Database queries", eg: "Guardium, native audit" },
  cloud:      { name: "Cloud control and storage", eg: "CloudTrail with data events" },
  cloudflow:  { name: "Cloud network flow", eg: "VPC flow logs" },
  hypervisor: { name: "Virtual machine hosts", eg: "ESXi, vCenter" },
  saas:       { name: "Other business apps", eg: "Salesforce, Slack" },
  agent:      { name: "AI agent activity", eg: "offmap" },
};

/** A log's name for use inside a sentence. Windows and Linux keep their capitals. */
export const inWords = l => /^(Windows|Linux)/.test(LOGS[l].name) ? LOGS[l].name : LOGS[l].name.toLowerCase();

export const QUESTIONS = {
  entry:    "How and when did they get in?",
  accounts: "Which accounts did they use?",
  moved:    "Where did they go?",
  data:     "What data did they open?",
  out:      "What did they take?",
};

export const STORES = { machine: "On the machine", central: "Central store", locked: "Central, can't be deleted" };
export const ATTACKERS = {
  leaves:  "Leaves logs alone",
  erases:  "Erases logs on machines they control",
  reaches: "Also reaches the central log store",
};

// A log can show that something happened without showing what was read or how much left.
const PROVES_DATA = {
  database: ["database"], mail: ["mail"], cloud: ["cloud"], saas: ["saas"],
  files: ["winsec", "endpoint", "linux", "hypervisor"],
};
const PROVES_OUT = ["network", "web", "cloudflow", "cloud", "mail", "saas"];

export const PROVEN = 0.9, LOST = 0.1;
export const status = s => s >= PROVEN ? "proven" : s <= LOST ? "lost" : "partial";

/** Log families that could record this step and also answer its question. */
export function witnesses(step, evidence) {
  const tech = evidence.techniques[step.t];
  if (!tech) throw new Error(`Unknown technique ${step.t}`);
  let logs = Object.keys(tech.logs[step.on] || {});
  for (const a of step.also || []) if (!logs.includes(a.log)) logs.push(a.log);
  logs = logs.filter(l => !(step.not || []).some(n => n.log === l));
  if (step.q === "data") logs = logs.filter(l => PROVES_DATA[step.kind].includes(l));
  if (step.q === "out") logs = logs.filter(l => PROVES_OUT.includes(l));
  return logs;
}

/** Turn a case file into day numbers counted from the first step. */
export function prepare(c, evidence) {
  const zero = Math.min(...c.steps.map(s => day(s.from)));
  const steps = c.steps.map(s => ({
    ...s, a: day(s.from) - zero, b: day(s.to || s.from) - zero, logs: witnesses(s, evidence),
  }));
  const control = steps.filter(s => s.control).map(s => s.a);
  return { ...c, steps, found: day(c.found) - zero, control: control.length ? Math.min(...control) : Infinity };
}

/** Share of a step's records from one log that still exist on the day of discovery, 0 to 1. */
export function survives(step, src, found, control, attacker) {
  if (!src || !src.on || !(src.days > 0)) return 0;
  const erased = attacker !== "leaves" && src.store === "machine"
    || attacker === "reaches" && src.store === "central";
  if (erased && control <= found) return 0;
  const end = Math.min(step.b, found), oldest = found - src.days;
  const span = end - step.a + 1;
  const kept = end - Math.max(step.a, oldest) + 1;
  return Math.max(0, Math.min(1, kept / span)) * (src.cover ?? 100) / 100;
}

/** Replay one prepared case. Uses the single best log per step; it never adds partial logs together. */
export function replay(pc, profile, { found = pc.found, attacker = "erases" } = {}) {
  const steps = pc.steps.map(s => {
    if (s.a > found) return { ...s, p: null, by: null };
    let p = 0, by = null;
    for (const l of s.logs) {
      const v = survives(s, profile[l], found, pc.control, attacker);
      if (v > p) { p = v; by = l; }
    }
    return { ...s, p, by };
  });
  const answers = {};
  for (const q of Object.keys(QUESTIONS)) {
    const own = steps.filter(s => s.q === q && s.p !== null);
    if (own.length) {
      const score = own.reduce((n, s) => n + s.p, 0) / own.length;
      answers[q] = { score, status: status(score) };
    }
  }
  const v = Object.values(answers);
  return {
    steps, answers, found,
    proven: v.filter(a => a.status === "proven").length, asked: v.length,
    score: v.length ? v.reduce((n, a) => n + a.score, 0) / v.length : 0,
  };
}

/** One plain sentence on why a replayed step can or can't be proven. */
export function explain(step, profile, found, control, attacker) {
  if (step.p === null) return "Hadn't happened yet.";
  const names = step.logs.map(l => inWords(l));
  const on = step.logs.filter(l => profile[l].on && profile[l].days > 0 && profile[l].cover > 0);
  if (!on.length) return names.length ? `Not recorded. You'd need ${names.join(" or ")}.` : "No log type here records this.";
  if (step.p > 0) {
    const s = profile[step.by], share = step.p / (s.cover / 100);
    return LOGS[step.by].name + (share > 0.999 ? "" : `, but only the last ${Math.max(1, Math.round(share * 100))}% is left`)
      + (s.cover < 90 ? `, on ${s.cover}% of systems` : "") + ".";
  }
  const kept = on.filter(l => survives(step, profile[l], found, control, "leaves") > 0);
  if (kept.length) return `Erased by the attacker: ${kept.map(l => inWords(l)).join(" and ")}.`;
  const l = on.reduce((a, b) => profile[a].days >= profile[b].days ? a : b);
  return `${LOGS[l].name} expired on day ${Math.min(step.b, found) + profile[l].days}, ${found - Math.min(step.b, found) - profile[l].days} days too early.`;
}

/** First discovery day on which a question can no longer be proven, or null if that never happens within `limit`. */
export function lastDays(pc, profile, attacker = "erases", limit = 2000) {
  const out = {};
  for (const q of Object.keys(QUESTIONS)) {
    const own = pc.steps.filter(s => s.q === q);
    if (!own.length) continue;
    out[q] = null;
    for (let d = Math.min(...own.map(s => s.a)); d <= limit; d++) {
      const a = replay(pc, profile, { found: d, attacker }).answers[q];
      if (a && a.status !== "proven") { out[q] = d; break; }
    }
  }
  return out;
}

/** People you would have to treat as affected when you can't show whose data was opened. */
export function presumed(answer, { held, touched }) {
  const t = Math.min(held, touched);
  return Math.round(t + (held - t) * (1 - (answer ? answer.score : 0)));
}

export const yearly = (src, price) => src.on ? (src.gb || 0) * src.days * price * 12 : 0;

/**
 * Best set of up to `max` log changes. Every combination on the menu is tried, so the result is the
 * true best for this menu, not a heuristic. Ties go to the cheaper set.
 */
export function plan(cases, profile, { attacker = "erases", max = 3, budget = Infinity, price = 0.03, menu = [90, 180, 365, 730, 1825] } = {}) {
  const steps = cases.flatMap((c, ci) => c.steps.filter(s => s.a <= c.found).map(s => ({ s, c, key: ci + s.q })));
  const groups = [...new Set(steps.map(x => x.key))];
  const perCase = groups.map(g => 1 / groups.filter(h => parseInt(h) === parseInt(g)).length / cases.length);
  const size = groups.map(g => steps.filter(x => x.key === g).length);
  const gi = steps.map(x => groups.indexOf(x.key));
  const vec = (l, src) => Float64Array.from(steps, ({ s, c }) => s.logs.includes(l) ? survives(s, src, c.found, c.control, attacker) : 0);
  const base = Object.fromEntries(Object.keys(LOGS).map(l => [l, vec(l, profile[l])]));
  const options = [];
  for (const l of Object.keys(LOGS)) {
    const now = profile[l], seen = new Set();
    for (const store of ["central", "locked"]) for (const days of menu) {
      if (now.on && days < now.days || now.on && now.store === "locked" && store !== "locked") continue;
      const next = { ...now, on: true, days, store, cover: Math.max(now.cover ?? 0, 95) };
      const v = vec(l, next), id = v.join();
      if (seen.has(id) || !v.some((x, i) => x > base[l][i] + 1e-9)) continue; // cheapest equivalent only
      seen.add(id);
      options.push({ l, next, v, cost: yearly(next, price) - yearly(now, price) });
    }
  }
  const names = Object.keys(LOGS), n = steps.length;
  const value = picks => {
    const sums = new Float64Array(groups.length);
    for (let i = 0; i < n; i++) {
      let p = 0;
      for (const l of names) { let b = base[l][i]; for (const o of picks) if (o.l === l) b = o.v[i]; if (b > p) p = b; }
      sums[gi[i]] += p;
    }
    let t = 0; for (let g = 0; g < groups.length; g++) t += sums[g] / size[g] * perCase[g];
    return t;
  };
  const cost = p => p.reduce((s, o) => s + o.cost, 0);
  const best = [{ picks: [], value: value([]), cost: 0 }];
  const walk = (start, picks) => {
    const k = picks.length;
    if (k) {
      const v = value(picks), c = cost(picks), b = best[k];
      if (c <= budget && (!b || v > b.value + 1e-9 || Math.abs(v - b.value) <= 1e-9 && c < b.cost)) best[k] = { picks: [...picks], value: v, cost: c };
    }
    if (k === max) return;
    for (let i = start; i < options.length; i++) if (!picks.some(p => p.l === options[i].l)) walk(i + 1, [...picks, options[i]]);
  };
  walk(0, []);
  const out = [best[0]];
  for (const b of best.slice(1)) if (b && b.value > out[out.length - 1].value + 1e-9) out.push(b);
  return out;
}

/** Check a logging profile typed or loaded by a person. Returns a clean copy or throws a readable error. */
export function cleanProfile(p) {
  if (!p || typeof p !== "object" || Array.isArray(p)) throw new Error("A profile must be a JSON object keyed by log type.");
  const out = {};
  for (const k of Object.keys(p)) if (!LOGS[k]) throw new Error(`Unknown log type "${k}". Use: ${Object.keys(LOGS).join(", ")}.`);
  for (const l of Object.keys(LOGS)) {
    const s = p[l] || { on: false };
    const num = (v, d, lo, hi, what) => {
      if (v === undefined || v === null || v === "") return d;
      if (typeof v === "boolean" || !Number.isFinite(+v) || +v < lo || +v > hi) throw new Error(`${l}: ${what} must be a number from ${lo} to ${hi}.`);
      return +v;
    };
    if (s.store !== undefined && !STORES[s.store]) throw new Error(`${l}: store must be one of ${Object.keys(STORES).join(", ")}.`);
    if (s.on !== undefined && typeof s.on !== "boolean") throw new Error(`${l}: on must be true or false.`);
    out[l] = { on: !!s.on, days: num(s.days, 90, 0, 36500, "days"), store: s.store || "machine", cover: num(s.cover, 100, 0, 100, "cover"), gb: num(s.gb, 0, 0, 1e6, "gb") };
  }
  return out;
}
