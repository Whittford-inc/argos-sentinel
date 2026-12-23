// The hunting workspace. All state is one small object in S.hunt; loaded log events are never saved.
import * as H from "./hunt.js";
import { LOGS, inWords } from "./engine.js";
import { flatten, parse, parseBytes, Runner, unpack } from "./events.js";
import { cleanLog } from "./clean.js";
import { Patterns, RULES, NEEDS, startHere } from "./patterns.js";
import { Indicators, readList, TIERS } from "./ioc.js";
import { demo } from "./demo.js";

const $ = id => document.getElementById(id), DAY = 86400000;
const num = n => Math.round(n).toLocaleString("en-US");
const plural = (n, w) => `${num(n)} ${w}${n === 1 ? "" : "s"}`;
const RESULT = { none: "No result yet", clean: "Nothing found", normal: "Hits, reviewed as normal", found: "Suspicious" };
const local = () => { const d = new Date(); return Math.round(Date.UTC(d.getFullYear(), d.getMonth(), d.getDate()) / DAY); };
const MAX = 150e6;

export function start(app) {
  const { esc, evidence, cases } = app;
  let hunts = [], attack = null, argos = null, run = null, files = [], busy = 0, last = null, mine = [];
  const once = new Map(), load1 = f => { if (!once.has(f)) once.set(f, app.get(f).catch(e => { once.delete(f); throw e; })); return once.get(f); };
  const today = local(), since0 = today - 21;
  const st = () => {
    const s = app.S.hunt;
    if (!["group", "story", "case", "text", "all"].includes(s.kind)) s.kind = "group";
    if (typeof s.group !== "string") s.group = "Scattered Spider";
    if (!cases.some(c => c.id === s.case)) s.case = "change";
    if (argos && !argos.stories.some(x => x.id === s.story)) s.story = (argos.stories.find(x => H.queue(x.t, hunts, app.S.profile, since0, today).length > 1) || argos.stories[0]).id;
    if (typeof s.text !== "string") s.text = "";
    if (!/^\d{4}-\d\d-\d\d$/.test(s.since || "") || Date.parse(s.since) / DAY > today) s.since = H.iso(today - 21);
    if (!["spl", "kql", "sigma"].includes(s.lang)) s.lang = "spl";
    if (!Number.isInteger(s.wait)) s.wait = 45;
    if (!s.results || typeof s.results !== "object") s.results = {};
    return s;
  };
  const since = () => Date.parse(st().since) / DAY;

  function scope() {
    const s = st();
    if (s.kind === "group") {
      const q = s.group.trim().toLowerCase(), g = attack.groups.find(g => [g.name, g.id, ...g.aka].some(n => n.toLowerCase() === q));
      const n = g && argos.actors[g.id];
      return g ? { name: g.name, ids: g.t, msg: [g.name.toLowerCase() === q ? "" : `${g.name} is ATT&CK's name for this group.`, n ? `Argos holds ${plural(n, "indicator")} tied to it. Drop a log file below to check for them.` : ""].filter(Boolean).join(" ") } : { name: s.group, ids: [], msg: s.group.trim() ? `ATT&CK has no group called "${s.group}". Pick one from the list, or paste an advisory.` : "Pick a group from the list." };
    }
    if (s.kind === "story") { const x = argos.stories.find(x => x.id === s.story); return { name: "this threat story", ids: H.readTechniques(x.t.join(" "), attack).ids, msg: `${plural(x.t.length, "technique")}${x.n ? ` and ${plural(x.n, "indicator")}` : ""} from the write-up.`, url: `https://whittford-inc.github.io/argos-sentinel/stories.html#${x.id}` }; }
    if (s.kind === "case") { const c = cases.find(c => c.id === s.case); return { name: `an attack like ${c.name}`, ids: [...new Set(c.steps.map(x => x.t))], msg: "" }; }
    if (s.kind === "all") return { name: "the full library", ids: [...new Set(hunts.flatMap(h => h.t))], msg: "" };
    const r = H.readTechniques(s.text, attack), m = [];
    if (!r.ids.length) m.push(s.text.trim() ? "No ATT&CK technique IDs in that text. They look like T1059 or T1059.001." : "Paste some text to start.");
    else m.push(`${plural(r.ids.length, "technique")} found.`);
    if (r.swapped.length) m.push(`Updated retired IDs: ${r.swapped.map(x => x.join(" is now ")).join(", ")}.`);
    if (r.unknown.length) m.push(`Not in ATT&CK ${evidence.attack_version}: ${r.unknown.join(", ")}.`);
    return { name: "this advisory", ids: r.ids, msg: m.join(" ") };
  }

  const resultOf = h => st().results[h.id]?.r || "none";
  const runOf = h => run?.results.find(r => r.id === h.id);
  // A file only speaks for a hunt if it held the right kind of event.
  // What it read is stored with the result, so a reload can't widen the claim.
  const read = h => { const r = runOf(h); return r?.seen ? { file: { seen: r.seen, first: r.first, last: r.last, hosts: r.hosts } } : {}; };
  const verdictOf = h => H.verdict(h, app.S.profile[h.log], resultOf(h), since(), today, st().results[h.id]?.file);

  function leftText(r) {
    if (!r) return ["Can't hunt", "Not collected"];
    if (r.left < 0) return ["Losing a day, daily", `${plural(r.lost, "day")} already gone`];
    if (r.left === 0) return ["Last day", "Starts expiring tonight"];
    return [plural(r.left, "day") + " left", `Until ${H.iso(today + r.left)}`];
  }

  function hero(sc) {
    const s = st(), list = H.preserve(sc.ids, app.S.profile, evidence, since(), today);
    $("scopeMsg").innerHTML = esc(sc.msg) + (sc.url ? ` <a href="${esc(sc.url)}">Read it in Argos Sentinel</a>` : "");
    for (const [id, k] of [["fGroup", "group"], ["fStory", "story"], ["fCase", "case"], ["fText", "text"]]) $(id).hidden = s.kind !== k;
    const span = Math.max(today - since(), 1), next = list.find(x => x.r.left >= 0), gone = list.filter(x => x.r.left < 0);
    const max = span + Math.max(7, Math.min(Math.max(...list.map(x => x.r.left), 7), Math.ceil(span * 1.2))), pct = d => Math.max(0, Math.min(100, d / max * 100));
    $("clock").textContent = !list.length ? (sc.ids.length ? "None of the logs you keep would show these techniques." : "Choose what to hunt for.")
      : next ? `${LOGS[next.l].name} starts losing this evidence ${next.r.left === 0 ? "tonight" : next.r.left === 1 ? "tomorrow" : `in ${next.r.left} days`}.${gone.length ? ` ${gone.length === 1 ? "One log has" : `${gone.length} logs have`} started already.` : ""}`
      : "Every log that could show this has started losing it. Save what's left today.";
    $("save").innerHTML = list.map(({ l, n, r }) => `<div class="step${r.left < 0 ? " gone" : ""}"><div><b>${LOGS[l].name}</b><span class="why">${r.left < 0 ? `Save now. ${plural(r.lost, "day")} already gone, and one more each day.` : r.left === 0 ? "Save today, before it starts to expire." : `Save by ${H.iso(today + r.left)}.`} Covers ${plural(n, "technique")}.${r.machine ? " Kept on the machine, so an intruder could erase it." : ""}</span></div>
      <div class="lane">${r.lost ? `<span class="act lostbar" style="left:0;width:${pct(Math.min(r.lost, span))}%"></span>` : ""}<span class="life" style="left:${pct(Math.min(r.lost, span))}%;width:${pct(r.lost ? span : span + r.left) - pct(Math.min(r.lost, span))}%"></span><i class="now" style="left:${pct(span)}%"></i></div></div>`).join("");
  }

  const f0 = h => runOf(h)?.count || 0;
  function huntList(sc) {
    const s = st(), open = document.activeElement?.id;
    const todo = h => (runOf(h)?.count || 0) > 0 && resultOf(h) === "none";
    const q = H.queue(sc.ids, hunts, app.S.profile, since(), today).sort((a, b) => todo(b.h) - todo(a.h)); // hits to review come first
    const shown = new Set([...document.querySelectorAll("#hunts details[open]")].map(d => d.dataset.id));
    const done = q.filter(x => resultOf(x.h) !== "none").length;
    $("queueTitle").textContent = q.length ? `${plural(q.length, "ready hunt")} for ${sc.name}${done ? `, ${done} done` : ""}` : `No ready hunts for ${sc.name}`;
    $("hunts").innerHTML = q.map(({ h, r, t }) => {
      const [a, b] = todo(h) ? [`Review ${plural(f0(h), "hit")}`, "Found in your file"] : leftText(r), v = verdictOf(h), f = runOf(h), from = r ? r.from : since();
      return `<article class="hunt${todo(h) || !r || r.left <= 7 ? " now-first" : ""}"><div class="left">${a}<small>${b}</small></div>
        <div><h3>${esc(h.title)}</h3><p>${esc(h.why)}</p><p class="small">${LOGS[h.log].name}. ${t.map(x => `<a href="https://attack.mitre.org/techniques/${x.replace(".", "/")}/">${x}</a>`).join(", ")}. Often normal: ${esc(h.normal.replace(/\.$/, ""))}.</p>
        <details data-id="${h.id}"${shown.has(h.id) ? " open" : ""}><summary>Query from ${H.iso(from)}</summary><pre tabindex="0">${esc(H.dated(h, s.lang, from))}</pre><button type="button" data-copy="${h.id}">Copy query</button></details></div>
        <label class="field">Result<select id="res-${h.id}" data-res="${h.id}">${Object.entries(RESULT).map(([k, n]) => `<option value="${k}"${k === resultOf(h) ? " selected" : ""}>${n}</option>`).join("")}</select>${f?.seen ? `<span>In your file: ${plural(f.count, "hit")} in ${num(f.seen)} events</span>` : run ? "<span>Your file has no events for this hunt</span>" : ""}</label>
        ${v ? `<div class="said${v.ok ? "" : " no"}">${esc(v.text)}${v.limits?.length ? ` It doesn't cover:<ul>${v.limits.map(x => `<li>${esc(x)}</li>`).join("")}</ul>` : ""}</div>` : ""}</article>`;
    }).join("");
    if (open?.startsWith("res-")) $(open)?.focus();
    const c = H.coverage(sc.ids, hunts, app.S.profile, evidence);
    const box = (title, list, f) => list.length ? `<details><summary>${title}</summary><ul>${list.map(x => `<li>${x.t} ${esc(x.name)}${f(x)}</li>`).join("")}</ul></details>` : "";
    $("rest").innerHTML = box(`${plural(c.seen.length, "more technique")} your logs record, but the library has no hunt for`, c.seen, x => `: ${x.on.map(l => inWords(l)).join(", ")}`)
      + box(`${plural(c.blind.length, "technique")} your logs don't record`, c.blind, x => `: you'd need ${x.logs.map(l => inWords(l)).join(" or ")}`)
      + box(`${plural(c.nolog.length, "technique")} with no log type to look in`, c.nolog, () => "");
  }

  function results() {
    const box = $("results"); $("clearFile").hidden = !run;
    if (!run) { box.innerHTML = ""; $("fileTitle").textContent = "Drop a file"; return; }
    const hit = run.results.filter(r => r.count).sort((a, b) => (a.hits[0]?.time ?? 0) - (b.hits[0]?.time ?? 0)), title = id => hunts.find(h => h.id === id).title;
    const ran = run.results.filter(r => r.seen).length;
    $("fileTitle").textContent = `${files.join(", ")}: ${num(run.total)} events`;
    const notes = [run.unknown && `${plural(run.unknown, "event")} of a kind nothing here reads.`, run.undated && `${num(run.undated)} had no usable date.`, run.skipped && `${num(run.skipped)} lines couldn't be read.`].filter(Boolean).join(" ");
    const all = hit.flatMap(r => r.hits.map(h => ({ ...h, id: r.id }))), times = all.map(h => h.time).filter(t => t !== null);
    const lo = Math.min(...run.results.filter(r => r.first !== null).map(r => r.first)), hi = Math.max(...run.results.filter(r => r.last !== null).map(r => r.last)), pos = t => (t - lo) / Math.max(1, hi - lo) * 98 + 1;
    all.sort((a, b) => (a.time ?? Infinity) - (b.time ?? Infinity));
    const when = t => t === null ? "No date" : new Date(t).toISOString().slice(0, 16).replace("T", " ");
    box.innerHTML = secrets(when) + first() + indicators(when) + patterns(when) + `<h3 class="part">Coldtrail's hunts</h3><p class="big">${!ran ? "None of the hunts could read these events." : hit.length ? `${plural(hit.length, "hunt")} of the ${ran} that could run found something.` : `Nothing found by the ${ran} hunts that could run.`}</p>
      <p class="small">${ran < hunts.length ? `${hunts.length - ran} hunts had nothing in the file they could check, so they prove nothing. ` : ""}${notes} Times are UTC.</p>
      ${times.length ? `<div class="lanes">${hit.map(r => `<div class="step"><div><b>${esc(title(r.id))}</b><span class="why">${plural(r.count, "hit")}</span></div><div class="lane">${r.hits.filter(h => h.time !== null).slice(0, 150).map(h => `<span class="hit" style="left:${pos(h.time)}%" title="${esc(when(h.time))} ${esc(h.host)}"></span>`).join("")}</div></div>`).join("")}</div><div class="axis"><span>${H.iso(Math.floor(lo / DAY))}</span><span>${H.iso(Math.floor(hi / DAY))}</span></div>` : ""}
      ${all.length ? `<details><summary>See ${all.length > 300 ? "the first 300 hits" : plural(all.length, "hit")} in order</summary><div class="tablewrap"><table class="hits"><thead><tr><th>Time</th><th>Hunt</th><th>System</th><th>User</th><th>Detail</th></tr></thead><tbody>${all.slice(0, 300).map(h => `<tr><td>${when(h.time)}</td><td>${esc(title(h.id))}</td><td>${esc(h.host)}</td><td>${esc(h.user)}</td><td>${esc(h.what.slice(0, 300))}</td></tr>`).join("")}</tbody></table></div></details>` : ""}` + community(when);
  }

  // Passwords and keys sitting in the log itself. Says where, never what.
  function secrets(when) {
    const s = run.secrets, n = Object.values(s.kinds).reduce((a, b) => a + b, 0), list = Object.entries(s.kinds).map(([k, v]) => plural(v, k)).join(", ");
    return `<h3 class="part">Passwords and keys in this log</h3><p class="big">${n ? `This log gives away ${list}.` : "None found."}</p>
      <p class="small">${n ? `Hidden everywhere on this page. Anyone who can open the log can still read them, so change them and stop them being logged. ` : ""}This looks for common forms, so an unusual one can slip through, as can a password typed into a user name box.</p>
      ${n ? `<ul class="iocs">${s.where.slice(0, 8).map(w => `<li class="ioc t-act"><div><b class="val">${w.kind[0].toUpperCase() + w.kind.slice(1)}</b><span class="why">In the ${esc(w.field)} field</span></div><div>${esc(w.host) || "No system named"}</div><div>${plural(w.count, "event")}<span class="why">${w.first === null ? "No date" : `From ${when(w.first)}`}</span></div></li>`).join("")}</ul>${s.where.length > 8 ? `<p class="small">And ${plural(s.where.length - 8, "other place")}.</p>` : ""}` : ""}
      <div class="row cleanrow"><label class="check"><input type="checkbox" id="maskNames" checked> Also swap user names, system names, email and inside addresses for stand-ins</label>${window.claude ? "" : `<button type="button" id="cleanSave">Save a cleaned copy</button>`}<button type="button" id="cleanCopy">Copy a cleaned copy</button></div><p id="cleanMsg" class="msg" role="status"></p>`;
  }

  // Everything serious that matched, gathered by system: the shortest answer to "where do I look?"
  function first() {
    const items = [], own = id => hunts.find(h => h.id === id);
    for (const r of run.results) if (r.count && own(r.id).level !== "low") for (const h of r.hits) items.push({ host: h.host, t: own(r.id).t, title: own(r.id).title });
    for (const r of run.community?.results || []) { const q = run.community.by.get(r.id); if (r.count && !q.broad && /critical|high/.test(q.level)) for (const h of r.hits) items.push({ host: h.host, t: q.t, title: q.title }); }
    for (const h of run.patterns.hits) items.push({ host: h.host, t: RULES[h.id].t, title: RULES[h.id].title });
    for (const h of run.ioc?.hits || []) if (h.tier === "act") for (const x of h.hosts) items.push({ host: x, t: [], title: "Known-bad indicator" });
    const l = startHere(items, attack); if (!l.length) return "";
    return `<h3 class="part">Start with ${esc(l[0].host)}</h3><p>It matches ${plural(l[0].titles.length, "serious finding")} across ${plural(l[0].stages.length, "stage")} of an attack. One finding is often innocent. Several stages on one system deserve the first look.</p><ul class="iocs">${l.slice(0, 5).map(h => `<li class="ioc"><div><b class="val">${esc(h.host)}</b><span class="why">${h.stages.map(s => esc(attack.tactics[s] || s)).join(", ")}</span></div><div class="wide2">${h.titles.slice(0, 6).map(esc).join("<br>")}${h.titles.length > 6 ? `<br>and ${h.titles.length - 6} more` : ""}</div></li>`).join("")}</ul>${l.length > 5 ? `<p class="small">And ${plural(l.length - 5, "other system")}.</p>` : ""}`;
  }

  function patterns(when) {
    const p = run.patterns, looked = Object.entries(NEEDS).filter(([k]) => p.looked[k]).map(([k, n]) => `${num(p.looked[k])} ${n}`), none = Object.entries(NEEDS).filter(([k]) => !p.looked[k]).map(([, n]) => n);
    return `<h3 class="part">Patterns across events</h3><p class="big">${p.hits.length ? `${plural(p.hits.length, "pattern")} no single event would show.` : looked.length ? "No patterns found." : "Nothing here to look for patterns in."}</p>
      <p class="small">${looked.length ? `Looked at ${looked.join(", ")}. ` : ""}${none.length ? `The file has no ${none.join(" or ")}, so patterns in those weren't checked. ` : ""}${p.filtered ? `${plural(p.filtered, "Windows log")} looked like a filtered export, so missing records there mean nothing. ` : ""}${p.full ? "The file was too big to keep every event for this, so some patterns may be missed." : ""}</p>
      ${p.hits.length ? `<ul class="iocs">${p.hits.slice(0, 40).map(h => { const r = RULES[h.id]; return `<li class="ioc${r.level === "medium" ? "" : " t-act"}"><div><b class="val">${r.title}</b><span class="why">${esc(h.what)}.</span></div><div><span class="why">${r.why} ${r.t.map(x => `<a href="https://attack.mitre.org/techniques/${x.replace(".", "/")}/">${x}</a>`).join(", ")}</span></div><div>${when(h.time)}<span class="why">${esc([h.host, h.user].filter(Boolean).join(", "))}. Often normal: ${r.normal.replace(/^./, c => c.toLowerCase())}.</span></div></li>`; }).join("")}</ul>${p.hits.length > 40 ? `<p class="small">And ${num(p.hits.length - 40)} more.</p>` : ""}` : ""}`;
  }

  // Published indicators: what matched, and how much each match is worth.
  function indicators(when) {
    const o = run.ioc; if (!o) return `<h3 class="part">Known-bad indicators</h3><p>The indicator list didn't load, so nothing was checked against it.</p>`;
    const n = t => o.hits.filter(h => h.tier === t), act = n("act"), check = n("check"), weak = n("weak"), a = o.asked;
    const row = h => `<li class="ioc t-${h.tier}"><div><b class="val">${esc(h.value)}</b><span class="why">${esc(h.why)}.${h.blocked ? ` Blocked ${h.blocked === h.count ? "every time" : `${num(h.blocked)} of ${plural(h.count, "time")}`}.` : ""}</span></div>
      <div>${esc([h.family, h.actor].filter(Boolean).join(", ") || h.label)}<span class="why">${h.url ? `<a href="${esc(h.url)}">${esc(h.source)}</a>` : esc(h.source)}${h.role === "story" ? `: ${esc(h.label)}` : ""}</span></div>
      <div>${plural(h.count, "event")}<span class="why">${h.first === null ? "No date" : when(h.first)}${h.hosts.length ? `, on ${esc(h.hosts.slice(0, 3).join(", "))}${h.hosts.length > 3 ? ` and ${h.hosts.length - 3} more` : ""}` : ""}</span>${attack.groups.some(g => g.id === h.actorId) ? `<button type="button" data-actor="${esc(h.actorId)}">Hunt for ${esc(h.actor)}</button>` : ""}</div></li>`;
    const list = (t, l) => `<h4>${t}</h4><ul class="iocs">${l.slice(0, 50).map(row).join("")}</ul>${l.length > 50 ? `<p class="small">And ${num(l.length - 50)} more.</p>` : ""}`;
    return `<h3 class="part">Known-bad indicators</h3><p class="big">${act.length ? `${plural(act.length, "match")} to look at now.`.replace("matchs", "matches") : check.length ? "Nothing urgent, but some matches are worth checking." : "No match worth your time."}</p>
      <p class="small">Checked ${plural(a.ip, "address").replace("addresss", "addresses")}, ${plural(a.name, "site name")} and ${plural(a.file, "file hash").replace("hashs", "hashes")} against ${num(o.total)} indicators${mine.length ? ", yours included" : ""}. The built-in ones are from ARGOS-Data, ${esc(o.built)}. Lists only hold what someone has already reported, so no match doesn't mean clean.${o.skippedMiners ? " The coin-miner list didn't load, so file hashes weren't checked against it." : ""}${o.skippedPhish ? ` The phishing list wasn't loaded, because the file didn't look like web or DNS activity, so ${o.skippedPhish === 1 ? "one site name wasn't" : `${num(o.skippedPhish)} site names weren't`} checked against it.` : ""}</p>
      ${act.length ? list(TIERS.act, act) : ""}${check.length ? list(TIERS.check, check) : ""}${weak.length ? `<details><summary>${plural(weak.length, "match")} that ${weak.length === 1 ? "is" : "are"} probably noise</summary>${list("", weak).replace("<h4></h4>", "")}</details>`.replace("matchs", "matches") : ""}`;
  }

  // Public Sigma rules. The serious ones are listed; the rest are a click away because they fire on normal work too.
  const LEVEL = ["critical", "high", "medium", "low", "informational"];
  function community(when) {
    const c = run.community; if (!c) return `<h3 class="part">Public Sigma rules</h3><p>The public rules didn't load, so none were run.</p>`;
    const hit = c.results.filter(r => r.count).map(r => ({ ...r, rule: c.by.get(r.id) })).sort((a, b) => LEVEL.indexOf(a.rule.level) - LEVEL.indexOf(b.rule.level) || a.count - b.count);
    const top = hit.filter(r => LEVEL.indexOf(r.rule.level) < 2 && !r.rule.broad), mid = hit.filter(r => r.rule.level === "medium" && !r.rule.broad), low = hit.filter(r => !top.includes(r) && !mid.includes(r));
    const ran = c.results.filter(r => r.seen && r.able).length, blind = c.results.filter(r => r.seen && !r.able).length;
    const one = r => `<details class="rule"><summary><b>${esc(r.rule.title)}</b> <span class="why">${esc(r.rule.level)}, ${plural(r.count, "hit")}</span></summary><p class="small">${esc(r.rule.why)} By ${esc(r.rule.by)}. <a href="https://github.com/SigmaHQ/sigma/blob/${esc(c.commit)}/${esc(r.rule.path)}">See the rule</a>${r.rule.normal ? `. Often normal: ${esc(r.rule.normal.replace(/\.$/, ""))}` : ""}.</p>
      <div class="tablewrap"><table class="hits"><thead><tr><th>Time</th><th>System</th><th>User</th><th>Detail</th></tr></thead><tbody>${r.hits.slice(0, 20).map(h => `<tr><td>${when(h.time)}</td><td>${esc(h.host)}</td><td>${esc(h.user)}</td><td>${esc(h.what.slice(0, 300))}</td></tr>`).join("")}</tbody></table></div></details>`;
    const fold = (t, l) => l.length ? `<details><summary>${t}</summary>${l.slice(0, 100).map(one).join("")}</details>` : "";
    return `<h3 class="part">Public Sigma rules</h3><p class="big">${top.length ? `${plural(top.length, "serious rule")} matched.` : "No serious rule matched."}</p>
      <p class="small">${num(ran)} of ${num(c.results.length)} community rules had events they could check.${blind ? ` ${num(blind)} more had the right kind of event but not the fields they need, so they prove nothing.` : ""} Rules from SigmaHQ, used under the <a href="https://github.com/SigmaHQ/Detection-Rule-License">Detection Rule License 1.1</a>.</p>
      ${top.map(one).join("")}${fold(`${plural(mid.length, "medium rule")} matched`, mid)}${fold(`${plural(low.length, "broad or low rule")} matched, often on normal work`, low)}`;
  }

  function quiet() {
    const s = st(), q = H.quietPath(app.S.profile, evidence, attack, s.wait), d = H.quietDay(app.S.profile, evidence, attack);
    $("wait").value = s.wait; $("waitText").textContent = plural(s.wait, "day");
    $("quietTitle").textContent = d === null ? "Your logs always show some stage of an attack" : d === 0 ? "There's already a route your logs would never show" : `After ${plural(d - 1, "day")}, a whole attack could be invisible to you`;
    $("path").innerHTML = q.stages.map(x => `<li class="${x.pick ? "" : "shut"}"><span>${esc(x.name)}</span><b>${x.pick ? esc(x.pick.name) : "No quiet route"}</b><span>${x.pick ? `Used by ${plural(x.pick.n, "group")}. You'd need ${x.pick.logs.slice(0, 3).map(l => inWords(l)).join(" or ")} for ${plural(s.wait, "day")}.` : `All ${x.total} known techniques still leave a trace.`}</span></li>`).join("");
  }

  function notes() {
    const s = st(), sc = scope(), q = H.queue(sc.ids, hunts, app.S.profile, since(), today), line = x => { const v = verdictOf(x.h); return `- **${x.h.title}** (${x.t.join(", ")}): ${v.text}${v.limits ? ` Doesn't cover: ${v.limits.join("; ")}.` : ""}`; };
    const part = (title, list, f) => list.length ? [`## ${title}`, "", ...list.map(f), ""] : [];
    const is = r => q.filter(x => resultOf(x.h) === r);
    return [`# Hunt handoff: ${sc.name}`, "", `Suspected start: ${s.since}. Written: ${H.iso(today)}. ${q.length - is("none").length} of ${q.length} hunts done.`, "",
      ...part("Suspicious", is("found"), line), ...part("Nothing found", is("clean"), line), ...part("Hits reviewed as normal", is("normal"), line),
      ...part("Still to run, most urgent first", is("none"), x => `- **${x.h.title}** (${x.t.join(", ")}): ${leftText(x.r).join(". ").toLowerCase().replace(/^./, c => c.toUpperCase())}.`),
      ...part("Logs to save", H.preserve(sc.ids, app.S.profile, evidence, since(), today), x => `- ${LOGS[x.l].name}: ${x.r.left < 0 ? `now, ${plural(x.r.lost, "day")} already gone` : `by ${H.iso(today + x.r.left)}`}`),
      "Made with Coldtrail. Log settings are as entered. Hosts, users and indicators are left out on purpose; add them where your team keeps them."].join("\n");
  }

  function draw() {
    if (!attack) return;
    const sc = scope(); hero(sc); huntList(sc); quiet(); app.save();
  }

    /** The cleaned copy, made only when asked for. Works on the events in memory, so .evtx comes out as text too. */
  function cleaned() { const names = $("maskNames")?.checked; return cleanLog(last.events, { names, flatten }); }
  function saveClean(how) {
    if (!last) return; const c = cleaned(), n = Object.entries(c.kinds).map(([k, v]) => plural(v, k)).join(", ") || "no secrets", said = `${n} hidden${c.swapped ? `, ${plural(c.swapped, "name or address").replace("addresss", "addresses")} swapped` : ""}. Skim it before you share it.`;
    if (how === "copy") { if (c.text.length > 5e6) { $("cleanMsg").textContent = "That's too big to copy. Run it on a smaller export."; return; } app.copy(c.text, "cleanMsg", `Copied the cleaned log: ${said}`); return; }
    const a = document.createElement("a"), u = URL.createObjectURL(new Blob([c.text], { type: "application/x-ndjson" })); a.href = u; a.download = `${(files[0] || "log").replace(/\.\w+$/, "").replace(/[^\w.-]+/g, "-")}-cleaned.jsonl`; document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(u), 10000);
    $("cleanMsg").textContent = `Saved the cleaned log: ${said}`;
  }
  async function addList(list) {
    let n = 0, bad = 0; const names = [];
    for (const f of list) { try { const r = readList(new TextDecoder().decode(await unpack(new Uint8Array(await f.arrayBuffer()))), f.name); if (r.list.length) { mine.push(...r.list); names.push(f.name); n += r.list.length; } else bad++; } catch { bad++; } }
    $("listMsg").textContent = `${n ? `Added ${plural(n, "indicator")} from ${names.length === 1 ? names[0] : `${names.length} files`}. ${num(mine.length)} of your own in use, until you close this page.` : "No indicators found."}${bad ? ` ${plural(bad, "file")} had none that could be read.` : ""}`;
    if (n && last) await apply(last.events, last.names, last.skipped, last.need);
  }
  const pause = () => new Promise(r => setTimeout(r));
  /** Run everything in slices, so the page stays usable. `need` says which big lists to fetch. */
  async function apply(events, names, skipped, need) {
    last = { events, names, skipped, need };
    const turn = ++busy, say = t => { $("fileTitle").textContent = t; };
    say("Loading rules and indicators…");
    const ok = p => p.catch(() => null), [sigma, ioc, miners, phish] = await Promise.all([ok(load1("data/sigma.json")), ok(load1("data/ioc.json")), need.hashes ? ok(load1("data/ioc-miners.json")) : null, need.web ? ok(load1("data/ioc-phish.json")) : null]);
    if (turn !== busy) return;
    const list = ioc && new Indicators(ioc, miners); if (list && phish) list.usePhish(phish); if (list && mine.length) list.useList(mine);
    const rules = sigma?.rules || [], own = new Set(hunts.map(h => h.id)), r = new Runner([...hunts, ...rules], list, new Patterns());
    let mark = performance.now();
    for (let i = 0; i < events.length; i += 500) {
      r.add(events.slice(i, i + 500));
      if (performance.now() - mark > 60) { say(`Checking ${num(i)} of ${num(events.length)} events…`); await pause(); if (turn !== busy) return; mark = performance.now(); }
    }
    const f = r.finish();
    run = { ...f, skipped, results: f.results.filter(x => own.has(x.id)).map(x => x.able ? x : { ...x, seen: 0 }),
      community: rules.length ? { commit: sigma.commit, by: new Map(rules.map(x => [x.id, x])), results: f.results.filter(x => !own.has(x.id)) } : null };
    files = names;
    for (const x of run.results) { const old = st().results[x.id]; if (!x.seen || old && !old.auto) continue; st().results[x.id] = { r: x.count ? "none" : "clean", auto: true, ...read({ id: x.id }) }; }
    results(); draw();
  }
  async function load(list) {
    const fs = [...list]; if (!fs.length) return;
    const size = fs.reduce((n, f) => n + f.size, 0);
    if (size > MAX) { $("fileTitle").textContent = `That's ${num(size / 1e6)} MB. Split it into parts of 150 MB or less.`; return; }
    $("fileTitle").textContent = "Reading…"; await new Promise(r => setTimeout(r, 30));
    const events = []; let skipped = 0; const need = { hashes: false, web: false }; const bad = [];
    for (const f of fs) { try { const p = parseBytes(await unpack(new Uint8Array(await f.arrayBuffer()))); const head = JSON.stringify(p.events.slice(0, 3000)); need.hashes ||= /[0-9a-f]{64}/i.test(head); need.web ||= /https?:\/\/|query_?name|dns|"(cs-)?(host|uri)|c-uri|"url|destinationhostname|"target":"[a-z0-9-]+\./i.test(head); if (!p.events.length) bad.push(f.name); for (const e of p.events) events.push(e); skipped += p.skipped; } catch { bad.push(f.name); } }
    if (!events.length) { run = null; results(); $("fileTitle").textContent = `Couldn't find any events in ${bad.join(", ")}.`; draw(); return; }
    await apply(events, fs.filter(f => !bad.includes(f.name)).map(f => f.name), skipped, need);
  }

  const fill = () => { const s = st(); $("scopeKind").value = s.kind; $("group").value = s.group; $("hcase").value = s.case; $("story").value = s.story; $("since").value = s.since; $("since").max = H.iso(today); $("advisory").value = s.text; $("lang").value = s.lang; };
  $("hcase").innerHTML = cases.map(c => `<option value="${c.id}">${esc(c.name)}</option>`).join("");
  const on = (id, ev, k) => $(id).addEventListener(ev, e => { st()[k] = e.target.value; draw(); });
  on("scopeKind", "change", "kind"); on("group", "input", "group"); on("hcase", "change", "case"); on("story", "change", "story"); on("advisory", "input", "text"); on("lang", "change", "lang");
  $("since").addEventListener("change", e => { if (e.target.value) st().since = e.target.value; draw(); fill(); });
  $("wait").addEventListener("input", e => { st().wait = +e.target.value; quiet(); app.save(); });
  $("hunts").addEventListener("change", e => { const id = e.target.dataset.res; if (id) { st().results[id] = { r: e.target.value, ...read({ id }) }; draw(); } });
  $("hunts").addEventListener("click", e => { const id = e.target.dataset.copy; if (!id) return; const h = hunts.find(h => h.id === id), r = H.reach(app.S.profile[h.log], since(), today); app.copy(H.dated(h, st().lang, r ? r.from : since()), "huntMsg", `Copied: ${h.title}.`); });
  $("copyNotes").addEventListener("click", () => app.copy(notes(), "huntMsg", "Copied the handoff notes. Hosts, users and indicators are left out."));
  $("copyLayer").addEventListener("click", () => { const sc = scope(); app.copy(JSON.stringify(H.layer(`Coldtrail: ${sc.name}`, H.coverage(sc.ids, hunts, app.S.profile, evidence), evidence.attack_version), null, 1), "huntMsg", "Copied. Save it as a .json file and open it in ATT&CK Navigator."); });
  $("hfile").addEventListener("change", e => { load(e.target.files).finally(() => { e.target.value = ""; }); });
  $("lfile").addEventListener("change", e => { addList([...e.target.files]).finally(() => { e.target.value = ""; }); });
  $("demo").addEventListener("click", () => { const p = parse(demo()); apply(p.events, ["Made-up intrusion"], 0, { hashes: false, web: false }); });
  $("results").addEventListener("click", e => {
    if (e.target.id === "cleanSave") return saveClean("save"); if (e.target.id === "cleanCopy") return saveClean("copy");
    const g = attack.groups.find(g => g.id === e.target.dataset?.actor); if (!g) return; st().kind = "group"; st().group = g.name; fill(); draw(); $("scopeKind").scrollIntoView({ block: "center" }); $("scopeKind").focus(); });
  $("clearFile").addEventListener("click", () => { busy++; run = null; last = null; files = []; const r = st().results; for (const k of Object.keys(r)) if (r[k].auto) delete r[k]; results(); draw(); });
  const drop = $("hdrop");
  for (const n of ["dragover", "dragleave", "drop"]) drop.addEventListener(n, e => { e.preventDefault(); drop.classList.toggle("over", n === "dragover"); if (n === "drop") load(e.dataTransfer.files); });

  Promise.all([app.get("data/hunts.json"), app.get("data/attack.json"), app.get("data/stories.json")]).then(([h, a, g]) => {
    hunts = h; attack = a; argos = g;
    $("story").innerHTML = g.stories.map(x => `<option value="${esc(x.id)}">${esc(x.date)}: ${esc(x.title)}</option>`).join("");
    $("groups").innerHTML = a.groups.map(g => `<option value="${esc(g.name)}">${esc(g.aka.slice(0, 4).join(", "))}</option>`).join("");
    // A link from another page can open a story or a group: ?story=ID or ?group=NAME.
    const q = new URLSearchParams(location.search), sid = q.get("story"), gname = q.get("group");
    if (sid && g.stories.some(x => x.id === sid)) { st().kind = "story"; st().story = sid; } else if (gname) { st().kind = "group"; st().group = gname; }
    fill(); draw();
  }).catch(e => { $("clock").textContent = `The hunt library didn't load (${e.message}). Reload the page.`; });
  return { draw };
}
