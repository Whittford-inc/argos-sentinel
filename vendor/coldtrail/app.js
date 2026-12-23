import * as E from "./engine.js";
import { measurer } from "./measure.js";

const $ = id => document.getElementById(id);
const esc = s => String(s).replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
const num = n => Math.round(n).toLocaleString("en-US");
const usd = n => "$" + num(n);
const WORD = { proven: "Can prove", partial: "Partly", lost: "Can't prove" };
const KEY = "coldtrail-v1";
const get = f => fetch(f).then(r => { if (!r.ok) throw new Error(`${f}: ${r.status}`); return r.json(); });

const [evidence, rawCases, history, example] = await Promise.all(["data/evidence.json", "data/cases.json", "data/history.json", "examples/typical.json"].map(get))
  .catch(e => { $("verdict").textContent = `The case files didn't load (${e.message}). If you opened this page from disk, serve the folder instead: python3 -m http.server`; throw e; });
const cases = rawCases.map(c => E.prepare(c, evidence));
const fresh = () => ({ id: "equifax", found: null, attacker: "erases", profile: E.cleanProfile(example), budget: 50000, price: 0.03, held: 1000000, touched: 50000, each: 5, hunt: {} });
let S = fresh();
const restore = s => {
  if (!s || typeof s !== "object") return;
  try { if (s.profile) S.profile = E.cleanProfile(s.profile); } catch { /* keep the example */ }
  if (cases.some(c => c.id === s.id)) S.id = s.id;
  if (E.ATTACKERS[s.attacker]) S.attacker = s.attacker;
  if (Number.isInteger(s.found) && s.found >= 0) S.found = s.found;
  if (s.hunt && typeof s.hunt === "object") S.hunt = s.hunt;
  for (const k of ["budget", "price", "held", "touched", "each"]) if (Number.isFinite(s[k]) && s[k] >= 0) S[k] = s[k];
};
try { restore(JSON.parse(localStorage.getItem(KEY))); } catch { /* storage off */ }
const save = () => { try { localStorage.setItem(KEY, JSON.stringify(S)); } catch { /* storage off */ } };

const now = () => cases.find(c => c.id === S.id);
const limit = c => Math.max(60, Math.ceil(c.found * 1.35));

function hero() {
  const c = now(), max = limit(c), found = Math.min(S.found ?? c.found, max);
  const r = E.replay(c, S.profile, { found, attacker: S.attacker }), pct = d => Math.max(0, Math.min(100, d / max * 100));
  $("cases").innerHTML = cases.map(x => `<button type="button" data-id="${x.id}" aria-pressed="${x.id === c.id}">${esc(x.name)}</button>`).join("");
  $("line").textContent = c.line + (c.note ? " " + c.note : "");
  $("src").innerHTML = `Found on ${esc(new Date(c.found * E.DAY + Math.min(...c.steps.map(s => E.day(s.from))) * E.DAY).toLocaleDateString("en-US", { timeZone: "UTC", year: "numeric", month: "long", day: "numeric" }))}. ${esc(c.how)}. ${c.foundApprox ? esc(c.foundApprox) + " " : ""}Source: ${c.sources.map(s => `<a href="${esc(s.url)}">${esc(s.name)}</a>`).join(", ")}.`;
  $("trail").innerHTML = r.steps.map(s => {
    const why = E.explain(s, S.profile, found, c.control, S.attacker), gone = s.p === 0;
    const erased = S.attacker !== "leaves" && c.control <= found;
    const lives = s.logs.filter(l => S.profile[l].on && S.profile[l].cover > 0 && !(erased && (S.profile[l].store === "machine" || S.attacker === "reaches" && S.profile[l].store === "central")));
    const end = lives.length ? Math.min(s.b, found) + Math.max(...lives.map(l => S.profile[l].days)) : null;
    return `<div class="step${gone ? " gone" : ""}${s.p === null ? " later" : ""}"><div><b>${esc(s.what)}</b><span class="why">${esc(why)}${s.approx ? ` <span title="${esc(s.approx)}">Date approximate.</span>` : ""}</span></div>
      <div class="lane">${end !== null && s.p !== null ? `<span class="life" style="left:${pct(s.a)}%;width:${pct(end) - pct(s.a)}%"></span>` : ""}<span class="act" style="left:${pct(s.a)}%;width:${pct(Math.min(s.b, Math.max(found, s.a))) - pct(s.a)}%"></span><i class="now" style="left:${pct(found)}%"></i></div></div>`;
  }).join("");
  const f = $("found"); f.max = max; f.value = found;
  f.setAttribute("aria-valuetext", `Day ${found}, ${r.proven} of ${r.asked} questions proven`);
  $("foundText").textContent = `day ${num(found)}`;
  $("actual").textContent = found === c.found ? "This is the real day" : `Reset to the real day, ${num(c.found)}`;
  $("actual").disabled = found === c.found;
  $("verdict").textContent = r.proven === r.asked ? `You could prove all ${r.asked} answers.` : r.proven ? `You could prove ${r.proven} of ${r.asked} answers.` : `You couldn't fully prove any of the ${r.asked} answers.`;
  const last = E.lastDays(c, S.profile, S.attacker);
  $("answers").innerHTML = Object.entries(r.answers).map(([q, a]) => {
    const d = last[q], first = Math.min(...c.steps.filter(s => s.q === q).map(s => s.a));
    const when = d === null ? "Lasts over five years" : d <= first ? "Never provable with these logs" : a.status === "proven" ? `Lost on day ${num(d)}` : `Lost since day ${num(d)}`;
    return `<li><span>${E.QUESTIONS[q]}</span><span class="st ${a.status}">${WORD[a.status]}</span><span class="small when">${when}</span></li>`;
  }).join("");
}

function logRows() {
  $("logRows").innerHTML = Object.entries(E.LOGS).map(([l, m]) => { const s = S.profile[l]; return `<tr class="${s.on ? "" : "off"}" data-l="${l}">
    <td><label><input type="checkbox" id="on-${l}" data-k="on"${s.on ? " checked" : ""}><span><b>${m.name}</b><small>${m.eg}</small></span></label></td>
    <td data-l="Days kept"><input type="number" id="days-${l}" data-k="days" min="0" max="36500" value="${s.days}" aria-label="${m.name}: days kept"></td>
    <td data-l="Where it's kept"><select id="store-${l}" data-k="store" aria-label="${m.name}: where it's kept">${Object.entries(E.STORES).map(([k, n]) => `<option value="${k}"${k === s.store ? " selected" : ""}>${n}</option>`).join("")}</select></td>
    <td data-l="Systems covered, %"><input type="number" id="cover-${l}" data-k="cover" min="0" max="100" value="${s.cover}" aria-label="${m.name}: percent of systems covered"></td>
    <td data-l="GB a day"><input type="number" id="gb-${l}" data-k="gb" min="0" step="any" value="${s.gb}" aria-label="${m.name}: gigabytes a day"></td></tr>`; }).join("");
}

function matrix() {
  const rs = cases.map(c => [c, E.replay(c, S.profile, { attacker: S.attacker })]), qs = Object.keys(E.QUESTIONS);
  const proven = rs.reduce((n, [, r]) => n + r.proven, 0), asked = rs.reduce((n, [, r]) => n + r.asked, 0);
  $("allTitle").textContent = `Across all eight, you could prove ${proven} of ${asked} answers`;
  $("grid").innerHTML = `<thead><tr><th scope="col"></th>${qs.map(q => `<th scope="col">${E.QUESTIONS[q]}</th>`).join("")}</tr></thead><tbody>` + rs.map(([c, r]) =>
    `<tr><th scope="row"><button type="button" data-id="${c.id}">${esc(c.name)}</button></th>${qs.map(q => { const a = r.answers[q]; return `<td>${a ? `<span class="cell ${a.status}">${WORD[a.status]}</span>` : `<span class="cell na">Not published</span>`}</td>`; }).join("")}</tr>`).join("") + "</tbody>";
}

const change = o => `${E.LOGS[o.l].name}: ${S.profile[o.l].on ? "keep" : "turn on and keep"} ${num(o.next.days)} days, ${o.next.store === "locked" ? "in a central store that can't be deleted" : "in a central store"}`;
let best = [];
function planner() {
  best = E.plan(cases, S.profile, { attacker: S.attacker, budget: S.budget, price: S.price });
  const base = best[0].value * 100;
  $("plan").innerHTML = best.slice(1).map(b => `<div class="opt"><strong>${b.picks.length === 1 ? "One change" : b.picks.length === 2 ? "Two changes" : "Three changes"}</strong><ul>${b.picks.map(o => `<li>${change(o)}</li>`).join("")}</ul><span>${b.cost < 0 ? "Saves " + usd(-b.cost) : usd(b.cost)} a year</span>
    <div class="meter" role="img" aria-label="Score goes from ${Math.round(base)} to ${Math.round(b.value * 100)} of 100"><i style="width:${b.value * 100}%"></i><u style="left:${base}%"></u></div><span class="small">Score ${Math.round(base)} to ${Math.round(b.value * 100)} of 100. The white mark is today.</span></div>`).join("")
    || `<p class="big">${base > 99 ? "Your logs already answer everything here." : "Nothing on the menu improves the score within this budget."}</p>`;
}

function price() {
  const c = now(), a = E.replay(c, S.profile, { found: Math.min(S.found ?? c.found, limit(c)), attacker: S.attacker }).answers.data;
  const people = E.presumed(a, S), real = Math.min(S.touched, S.held), extra = (people - real) * S.each, top = Math.max(people, real, 1);
  $("costOut").innerHTML = `<p class="big">${extra >= 1 ? `In the ${esc(c.name)} replay, not knowing adds ${usd(extra)}.` : `In the ${esc(c.name)} replay, you could show exactly who was affected.`}</p>
    <div class="bars"><div><span>Really affected: ${num(real)}</span><i style="width:${real / top * 100}%"></i></div><div class="r"><span>You'd have to tell: ${num(people)}</span><i style="width:${people / top * 100}%"></i></div></div>`;
}

function proof() {
  $("history").innerHTML = history.map(h => {
    const r = E.replay(cases.find(c => c.id === h.case), E.cleanProfile(h.profile), { attacker: "leaves" });
    const ok = Object.entries(h.expect).every(([q, s]) => r.answers[q].status === s), n = r.proven;
    return `<div class="h"><h3>${esc(h.name)}</h3><p><span>What was published</span>${esc(h.published)} <a href="${esc(h.source.url)}">${esc(h.source.name)}</a></p><p><span>What the model says</span>${n ? `Could prove ${n} of ${r.asked} answers.` : `Couldn't prove any of ${r.asked} answers.`} Given: ${esc(h.input)}${/[.]$/.test(h.input) ? "" : "."}</p><p class="st ${ok ? "proven" : "lost"}">${ok ? "Matches" : "Differs"}</p></div>`;
  }).join("");
}

function brief() {
  const rs = cases.map(c => [c, E.replay(c, S.profile, { attacker: S.attacker })]);
  const proven = rs.reduce((n, [, r]) => n + r.proven, 0), asked = rs.reduce((n, [, r]) => n + r.asked, 0), b = best.at(-1);
  return [`# What we could prove after a breach`, ``, `We replayed eight documented breaches against our current logs. On the day each was discovered, we could prove ${proven} of ${asked} answers.`, ``,
    `| Breach | Found on day | Proven | What we couldn't prove |`, `|---|---|---|---|`,
    ...rs.map(([c, r]) => `| ${c.name} | ${c.found} | ${r.proven} of ${r.asked} | ${Object.entries(r.answers).filter(([, a]) => a.status !== "proven").map(([q]) => E.QUESTIONS[q]).join(" ") || "Nothing"} |`), ``,
    ...(best.length > 1 ? [`## What to change`, ``, ...b.picks.map(o => `- ${change(o)}`), ``, `Estimated storage cost: ${usd(b.cost)} a year. Score: ${Math.round(best[0].value * 100)} to ${Math.round(b.value * 100)} of 100.`, ``] : []),
    `## Assumptions`, ``, `Attacker: ${E.ATTACKERS[S.attacker].toLowerCase()}. Logging settings are as entered, not verified, unless measured from an export. Results assume that records which exist are found and understood. Storage at $${S.price} per GB a month; licences and staff time are extra.`].join("\n");
}

let timer;
const draw = () => { hero(); price(); save(); };
let hunting = null;
const all = () => { draw(); matrix(); hunting?.draw(); clearTimeout(timer); timer = setTimeout(planner, 60); };
const fields = () => { logRows(); $("attacker").value = S.attacker; for (const k of ["budget", "price", "held", "touched", "each"]) $(k).value = S[k]; };
const say = (id, text) => { $(id).textContent = text; };
async function copy(text, id, done) { try { await navigator.clipboard.writeText(text); say(id, done); } catch { say(id, "The browser blocked copying. Allow clipboard access and try again."); } }

$("attacker").innerHTML = Object.entries(E.ATTACKERS).map(([k, n]) => `<option value="${k}">${n}</option>`).join("");
$("mlog").innerHTML = Object.entries(E.LOGS).map(([k, m]) => `<option value="${k}">${m.name}</option>`).join("");
$("ver").textContent = evidence.attack_version;
for (const id of ["cases", "grid"]) $(id).addEventListener("click", e => {
  const b = e.target.closest("[data-id]"); if (!b) return;
  S.id = b.dataset.id; S.found = null; draw();
  if (id === "grid") scrollTo(0, 0); else document.querySelector(`#cases [data-id="${S.id}"]`).focus();
});
$("found").addEventListener("input", e => { S.found = +e.target.value === now().found ? null : +e.target.value; draw(); });
$("actual").addEventListener("click", () => { S.found = null; draw(); });
$("attacker").addEventListener("change", e => { S.attacker = e.target.value; all(); });
$("logRows").addEventListener("input", e => {
  const k = e.target.dataset.k, row = e.target.closest("tr"), l = row.dataset.l, s = S.profile[l];
  if (k === "on") { s.on = e.target.checked; row.classList.toggle("off", !s.on); }
  else if (k === "store") s.store = e.target.value;
  else { if (e.target.value === "" || !e.target.validity.valid) return; s[k] = +e.target.value; }
  all();
});
for (const k of ["budget", "price", "held", "touched", "each"]) $(k).addEventListener("input", e => {
  if (e.target.value === "" || +e.target.value < 0) return;
  S[k] = +e.target.value; price(); save(); if (k === "budget" || k === "price") { clearTimeout(timer); timer = setTimeout(planner, 150); }
});
$("copyProfile").addEventListener("click", () => copy(JSON.stringify(S.profile, null, 1), "profileMsg", "Copied. Save it as a .json file to load it again or use it on the command line."));
$("copyBrief").addEventListener("click", () => copy(brief(), "briefMsg", "Copied. Paste it into a document or email."));
$("resetProfile").addEventListener("click", () => { S.profile = E.cleanProfile(example); say("profileMsg", "Back to the example company."); fields(); all(); });
$("loadProfile").addEventListener("change", async e => {
  const f = e.target.files[0]; if (!f) return;
  try { S.profile = E.cleanProfile(JSON.parse(await f.text())); say("profileMsg", `Loaded ${f.name}.`); fields(); all(); } catch (err) { say("profileMsg", `Couldn't load ${f.name}. ${err.message}`); }
  e.target.value = "";
});

async function measure(file) {
  if (!file) return;
  const l = $("mlog").value, m = measurer(), out = $("mout"); out.textContent = "Reading…";
  try {
    const reader = file.stream().pipeThrough(new TextDecoderStream()).getReader(); let rest = "";
    for (;;) { const { value, done } = await reader.read(); if (done) break; const parts = (rest + value).split(/\r?\n/); rest = parts.pop(); for (const p of parts) m.add(p); if (rest.length > 1e6) { m.add(rest); rest = ""; } }
    m.add(rest);
  } catch (e) { out.textContent = `Couldn't read ${file.name}. ${e.message}`; return; }
  const r = m.result();
  if (!r.ok) { out.textContent = `No usable dates in ${file.name}. It needs text lines with a full date, including the year.`; return; }
  const said = S.profile[l], day = t => new Date(t).toLocaleDateString("en-US", { timeZone: "UTC", dateStyle: "medium" });
  out.innerHTML = `<strong>${esc(file.name)} goes back ${num(r.reach)} days.</strong><p>Oldest record ${day(r.first)}, newest ${day(r.last)}. ${num(r.dated)} of ${num(r.lines)} lines had a usable date.${r.gap ? ` Longest silence: ${num(r.gap)} days, from ${day(r.gapFrom)}.` : ""}</p><p>${said.on ? `Your settings say ${num(said.days)} days. ` : ""}An export can be cut short by whoever made it, so check it holds everything available.</p>`;
  const b = document.createElement("button"); b.type = "button"; b.textContent = `Use ${num(r.reach)} days for ${E.inWords(l)}`;
  b.addEventListener("click", () => { S.profile[l] = { ...S.profile[l], on: true, days: Math.min(r.reach, 36500) }; fields(); all(); b.textContent = "Used"; b.disabled = true; });
  out.append(b);
}
$("mfile").addEventListener("change", e => { measure(e.target.files[0]); e.target.value = ""; });
const drop = $("drop");
for (const n of ["dragover", "dragleave", "drop"]) drop.addEventListener(n, e => { e.preventDefault(); drop.classList.toggle("over", n === "dragover"); if (n === "drop") measure(e.dataTransfer.files[0]); });

// Two views on one page, so links work wherever it is hosted.
function route() {
  const h = location.hash.slice(1), target = h ? document.getElementById(h) : null, own = target?.closest("[data-view]")?.dataset.view;
  const view = h === "hunt" || h === "replay" ? h : own || document.body.dataset.view || "hunt";
  document.body.dataset.view = view;
  for (const [id, v] of [["tabHunt", "hunt"], ["tabReplay", "replay"]]) { if (v === view) $(id).setAttribute("aria-current", "page"); else $(id).removeAttribute("aria-current"); }
  if (target) target.scrollIntoView(); else if (h === "hunt" || h === "replay") scrollTo(0, 0);
}
addEventListener("hashchange", route);
// Inside Argos Sentinel, stories open in the page around this one and everything else in a new tab.
if (document.documentElement.classList.contains("argos")) document.addEventListener("click", e => {
  const a = e.target.closest?.("a[href^='http']"); if (!a) return; const story = /\/argos-sentinel\/(stories\.html#[\w.-]+)$/.exec(a.href);
  if (story) { e.preventDefault(); top.location.href = new URL("../../" + story[1], location.href).href; } else { a.target = "_blank"; a.rel = "noopener"; }
}, true);

window.claude?.hot?.snapshot?.(() => S);
const { start: startHunt } = await import("./huntview.js");
const start = d => { restore(d); hunting = startHunt({ get S() { return S; }, save, copy, get, esc, evidence, cases: rawCases }); fields(); proof(); all(); route(); };
if (window.claude?.hot?.ready) window.claude.hot.ready(start); else start();
