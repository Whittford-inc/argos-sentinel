// Live hunting: what can still be seen, how long it lasts, and what a finished hunt proves.
import { LOGS, inWords } from "./engine.js";

/** Technique IDs in any text. Retired IDs are swapped for their replacements. */
export function readTechniques(textIn, attack) {
  const known = new Set(), swapped = [], unknown = new Set();
  for (const m of String(textIn).toUpperCase().matchAll(/\bT\d{4}(?:\.\d{3})?\b/g)) {
    let id = m[0]; const from = id;
    for (let i = 0; i < 5 && attack.replaced[id]; i++) id = attack.replaced[id];
    if (!attack.techniques[id]) { unknown.add(from); continue; }
    if (id !== from && !swapped.some(s => s[0] === from)) swapped.push([from, id]);
    known.add(id);
  }
  return { ids: [...known], swapped, unknown: [...unknown] };
}

/** Log families that could record a technique on any platform. A parent with none borrows from its sub-techniques, and the reverse. */
export function seenBy(id, evidence) {
  const fams = t => new Set(Object.values(evidence.techniques[t]?.logs || {}).flatMap(o => Object.keys(o)));
  let s = fams(id);
  if (!s.size && !id.includes(".")) s = new Set(Object.keys(evidence.techniques).filter(t => t.startsWith(id + ".")).flatMap(t => [...fams(t)]));
  if (!s.size && id.includes(".")) s = fams(id.split(".")[0]);
  return [...s];
}

/** What one log can still show about activity since a given day. Days are day numbers. */
export function reach(src, since, today) {
  if (!src.on || !(src.days > 0) || !(src.cover > 0)) return null;
  const oldest = today - src.days, left = since - oldest;
  return { from: Math.max(since, oldest), left, lost: Math.max(0, -left), cover: src.cover, machine: src.store === "machine" };
}

/** Ready-made hunts for these techniques, the ones whose evidence disappears first at the top. */
export function queue(ids, hunts, profile, since, today) {
  const want = new Set(ids), covers = t => want.has(t) || [...want].some(w => w.startsWith(t + ".") || t.startsWith(w + "."));
  const list = hunts.filter(h => h.t.some(covers)).map(h => ({ h, r: reach(profile[h.log], since, today), t: h.t.filter(covers) }));
  const LEVEL = { critical: 0, high: 1, medium: 2, low: 3 };
  const rank = x => !x.r ? 1e9 : x.r.left < 0 ? -1 : x.r.left;
  return list.sort((a, b) => rank(a) - rank(b) || LEVEL[a.h.level] - LEVEL[b.h.level] || a.h.title.localeCompare(b.h.title));
}

/** Techniques split by what your logs can do for them. */
export function coverage(ids, hunts, profile, evidence) {
  const out = { ready: [], seen: [], blind: [], nolog: [] };
  for (const t of ids) {
    const logs = seenBy(t, evidence), on = logs.filter(l => profile[l].on && profile[l].days > 0 && profile[l].cover > 0);
    const item = { t, name: evidence.techniques[t].name, logs, on };
    if (!logs.length) out.nolog.push(item);
    else if (!on.length) out.blind.push(item);
    else if (hunts.some(h => (h.t.includes(t) || h.t.some(x => x.startsWith(t + "."))) && on.includes(h.log))) out.ready.push(item);
    else out.seen.push(item);
  }
  return out;
}

/** Logs to save before they roll off, soonest first. */
export function preserve(ids, profile, evidence, since, today) {
  const uses = {};
  for (const t of ids) for (const l of seenBy(t, evidence)) uses[l] = (uses[l] || 0) + 1;
  return Object.entries(uses).map(([l, n]) => ({ l, n, r: reach(profile[l], since, today) })).filter(x => x.r)
    .sort((a, b) => Math.max(-1, a.r.left) - Math.max(-1, b.r.left) || b.n - a.n);
}

const ORDER = ["initial-access", "execution", "persistence", "privilege-escalation", "credential-access", "discovery", "lateral-movement", "collection", "command-and-control", "exfiltration", "impact"];

/**
 * For each stage of an attack, the technique most groups use that leaves nothing behind after `wait` days.
 * Logs kept on the machine don't count, because an intruder with that long can erase them.
 */
export function quietPath(profile, evidence, attack, wait) {
  const used = {}; for (const g of attack.groups) for (const t of g.t) used[t] = (used[t] || 0) + 1;
  const lasts = l => profile[l].on && profile[l].cover > 0 && profile[l].days >= wait && profile[l].days > 0 && profile[l].store !== "machine";
  const stages = ORDER.map(tac => {
    const all = Object.keys(used).filter(t => attack.techniques[t].includes(tac)).map(t => ({ t, name: evidence.techniques[t].name, n: used[t], logs: seenBy(t, evidence) })).filter(x => x.logs.length).sort((a, b) => b.n - a.n || a.t.localeCompare(b.t));
    const quiet = all.filter(x => !x.logs.some(lasts));
    return { tac, name: attack.tactics[tac], pick: quiet[0] || null, quiet: quiet.length, total: all.length };
  }).filter(s => s.total);
  return { stages, open: stages.filter(s => s.pick).length };
}

/** First day on which every stage has a route these logs no longer show. */
export function quietDay(profile, evidence, attack, limit = 2000) {
  const days = [0, ...new Set(Object.values(profile).filter(s => s.on).map(s => s.days + 1))].sort((a, b) => a - b);
  for (const d of days) { if (d > limit) break; const q = quietPath(profile, evidence, attack, d); if (q.open === q.stages.length) return d; }
  return null;
}

const D = 86400000;
export const iso = d => new Date(d * D).toISOString().slice(0, 10);

/**
 * What a finished hunt lets you say. `run` is a result from a file you loaded, if there is one.
 * A hunt that never had a matching kind of event to look at proves nothing, and says so.
 */
export function verdict(h, src, result, since, today, run) {
  const log = inWords(h.log);
  if (result === "none") return null;
  const r = reach(src, since, today);
  if (run && !run.seen) return { ok: false, text: `Proves nothing yet: the file had no ${log} for this hunt to read.` };
  if (!run && !r) return { ok: false, text: `Proves nothing: ${log} isn't collected, by your settings.` };
  let from, to, where, limits = [];
  if (run) {
    if (run.first === null) return { ok: false, text: `Checked ${run.seen.toLocaleString("en-US")} events, but none had a usable date, so there's no period to rule out.` };
    from = Math.floor(run.first / D); to = Math.floor(run.last / D);
    where = `${run.seen.toLocaleString("en-US")} events${run.hosts ? ` from ${run.hosts.toLocaleString("en-US")} ${run.hosts === 1 ? "system" : "systems"}` : ""}`;
    if (from > since) limits.push(`${iso(since)} to ${iso(from - 1)}`);
    if (to < today) limits.push(`${iso(to + 1)} onward`);
    limits.push("systems missing from the file");
  } else {
    from = r.from; to = today; where = `${log} on ${src.cover}% of systems`;
    if (r.lost) limits.push(`${iso(since)} to ${iso(from - 1)}, which has already expired`);
    if (src.cover < 100) limits.push(`the other ${Math.round((100 - src.cover) * 10) / 10}% of systems`);
  }
  if (src.store === "machine") limits.push("anything erased on the machine itself");
  limits.push("versions of the technique this query doesn't look for");
  const lead = result === "found" ? "Suspicious activity found in" : result === "normal" ? "Hits reviewed and judged normal in" : "Nothing found in";
  return { ok: true, from, to, text: `${lead} ${where}, ${iso(from)} to ${iso(to)}.`, limits };
}

/** Add a start date to a generated query. */
export function dated(h, kind, from) {
  const d = iso(from);
  if (kind === "spl") return `earliest="${d.slice(5, 7)}/${d.slice(8)}/${d.slice(0, 4)}:00:00:00" ${h.spl}`;
  if (kind === "kql") { const [table, ...rest] = h.kql.split("\n"); return [table, `| where ${table.startsWith("Device") ? "Timestamp" : "TimeGenerated"} >= datetime(${d})`, ...rest].join("\n"); }
  return h.sigma;
}

/** ATT&CK Navigator layer of what can be hunted, seen and not seen. */
export function layer(name, cov, version) {
  const put = (list, color, score, word) => list.map(x => ({ techniqueID: x.t, color, score, comment: x.on.length ? `${word}: ${x.on.map(l => LOGS[l].name).join(", ")}` : word }));
  return {
    name, domain: "enterprise-attack", versions: { attack: version.split(".")[0], navigator: "5.1.0", layer: "4.5" },
    description: "Made with Coldtrail from the logs described in it.",
    techniques: [...put(cov.ready, "#16478f", 100, "Ready hunt"), ...put(cov.seen, "#8db9f5", 50, "Recorded, no ready hunt"), ...put(cov.blind, "#c8102e", 0, "Not recorded")],
    legendItems: [{ label: "Ready hunt", color: "#16478f" }, { label: "Recorded, no ready hunt", color: "#8db9f5" }, { label: "Not recorded", color: "#c8102e" }],
  };
}
