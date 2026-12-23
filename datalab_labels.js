/* Argos Sentinel: Data Lab "Labeled news explorer". Filters, trends, spikes, country comparison, entity view, context from other Argos series, export.
   Reads labels_all/ (index.json, agg.json, t_<topic>.json, <CC>_<n>.json) and datalab.json from the same folder. Nothing is sent anywhere.
   Every article here was labeled by a machine (held-out accuracy 0.771); topic, tone and entities can be wrong. Country-pair relations are not shown. */
(function () {
"use strict";
const $ = (i) => document.getElementById(i);
const H = (s) => String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
var ARCH="https://raw.githubusercontent.com/Whittford-inc/argos-labels-archive/main/";
function archJ(p){return fetch(ARCH+p+".gz").then(function(r){if(!r.ok)throw 0;return new Response(r.body.pipeThrough(new DecompressionStream("gzip"))).json()})}
function labJ(p){if(window.__argosArchOnly)return archJ(p);return fetch(p,{cache:"no-store"}).then(function(r){if(!r.ok)throw 0;return r.json()}).catch(function(){window.__argosArchOnly=1;return archJ(p)})}
const J = (u) => (/^labels_all\//.test(u) ? labJ(u).catch(() => null) : fetch(u, { cache: "no-cache" }).then((r) => (r.ok ? r.json() : null)).catch(() => null));
const P = ["cc", "t", "tone", "conf", "from", "to", "q", "ent", "cmp"];
const S = {}; P.forEach((k) => (S[k] = ""));
let IDX = null, AGG = null, DL = null, SITE = null, DAYS = [], TOPICS = [], ROWS = [], SRC = "", SHOWN = 100, FILT = [];
const nm = (c) => (IDX && IDX.cc[c] ? IDX.cc[c].n : c);
const TONE = { neg: (t) => t <= -1, neu: (t) => t === 0, pos: (t) => t >= 1 };
const CONFC = { high: "var(--green)", medium: "var(--orange)", low: "var(--red)" };

function readUrl() { const u = new URLSearchParams(location.search); P.forEach((k) => (S[k] = u.get("l_" + k) || "")); }
function writeUrl() {
  const u = new URLSearchParams(location.search);
  P.forEach((k) => { if (S[k]) u.set("l_" + k, S[k]); else u.delete("l_" + k); });
  const q = u.toString(); history.replaceState(null, "", location.pathname + (q ? "?" + q : "") + location.hash);
}
function sec() {
  const old = $("s-finds"); if (!old || $("s-lab")) return null;
  const d = document.createElement("div");
  d.innerHTML = '<h2 class="sec" id="s-lab">Labeled news explorer</h2><p class="m">Machine-labeled global news. Filter it, watch it over time, compare countries, follow an entity, and take the results with you. Labels come from a model with held-out accuracy of 0.771, so treat them as leads, not facts.</p><div class="card" id="lab-card"><p class="m" id="lab-load">Loading the labeled archive…</p></div>';
  old.parentNode.insertBefore(d, old);
  const nav = document.querySelector(".sx-jump"); if (nav) { const a = document.createElement("a"); a.href = "#s-lab"; a.textContent = "Labeled news"; nav.insertBefore(a, nav.children[1] || null); }
  return $("lab-card");
}
function opts(list, cur, any) { return '<option value="">' + any + "</option>" + list.map((o) => '<option value="' + H(o[0]) + '"' + (o[0] === cur ? " selected" : "") + ">" + H(o[1]) + "</option>").join(""); }
function build(card) {
  const ccs = Object.keys(IDX.cc).sort((a, b) => nm(a).localeCompare(nm(b))).map((c) => [c, nm(c) + " (" + IDX.cc[c].rows.toLocaleString() + ")"]);
  const tc = {}; AGG.rows.forEach((r) => (tc[r[1]] = (tc[r[1]] || 0) + r[3]));
  TOPICS = Object.keys(tc).sort((a, b) => tc[b] - tc[a]);
  const tops = TOPICS.map((t) => [t, t.replace(/_/g, " ") + " (" + tc[t].toLocaleString() + ")"]);
  card.innerHTML = '<div class="ctl"><select id="lb-cc" aria-label="Country">' + opts(ccs, S.cc, "All countries") + '</select><select id="lb-t" aria-label="Topic">' + opts(tops, S.t, "All topics") + '</select><select id="lb-tone" aria-label="Tone">' + opts([["neg", "Negative tone"], ["neu", "Neutral tone"], ["pos", "Positive tone"]], S.tone, "Any tone") + '</select><select id="lb-conf" aria-label="Label confidence">' + opts([["high", "High confidence"], ["medium", "Medium confidence"], ["low", "Low confidence"]], S.conf, "Any confidence") + '</select></div>' +
    '<div class="ctl"><label class="m">From <input id="lb-from" type="date" min="' + DAYS[0] + '" max="' + DAYS[DAYS.length - 1] + '" value="' + H(S.from) + '"></label><label class="m">To <input id="lb-to" type="date" min="' + DAYS[0] + '" max="' + DAYS[DAYS.length - 1] + '" value="' + H(S.to) + '"></label><input id="lb-q" type="search" placeholder="Words in the headline or source" value="' + H(S.q) + '" aria-label="Text filter"><input id="lb-ent" type="search" placeholder="Entity, e.g. OpenAI" value="' + H(S.ent) + '" aria-label="Entity filter"><button id="lb-reset" type="button">Reset</button><button id="lb-link" type="button">Copy link</button></div>' +
    '<div id="lb-sum" class="m"></div><div id="lb-trend"></div><div id="lb-spk"></div><div id="lb-ent-v"></div><div id="lb-ctx"></div><div id="lb-cmp"></div><div class="ctl" id="lb-exp"></div><details id="lb-sqld" class="sx-fold"><summary><h3 style="display:inline;font:600 16px var(--font)">Run SQL on these results</h3></summary><p class="m">Tables: <code>articles</code> (the articles matching your filters: date, headline, url, source, topic, tone, subtype, confidence, entities, country) and <code>daily</code> (country, topic, date, n, tone_sum for the whole archive). Read-only queries run in your browser on a copy of the data.</p><textarea id="lb-sql" rows="4" spellcheck="false" style="width:100%;font:13px var(--mono);padding:8px;border-radius:10px;border:1px solid var(--sep);background:var(--fill);color:var(--label)">SELECT topic, SUM(n) AS articles, ROUND(1.0*SUM(tone_sum)/SUM(n),2) AS mean_tone FROM daily GROUP BY topic ORDER BY articles DESC</textarea><div class="ctl" style="margin-top:6px"><button type="button" id="lb-run">Run</button><span class="m" id="lb-sqlm"></span></div><div id="lb-sqlr" style="overflow:auto"></div></details><div id="lb-res" style="overflow:auto"></div><p class="m" id="lb-more"></p>';
  ["lb-cc", "lb-t", "lb-tone", "lb-conf", "lb-from", "lb-to"].forEach((id) => ($(id).onchange = pull));
  ["lb-q", "lb-ent"].forEach((id) => ($(id).oninput = debounce(pull, 250)));
  $("lb-reset").onclick = () => { P.forEach((k) => (S[k] = "")); build(card); update(true); };
  $("lb-link").onclick = () => { writeUrl(); navigator.clipboard && navigator.clipboard.writeText(location.href).then(() => ($("lb-link").textContent = "Copied"), () => {}); setTimeout(() => ($("lb-link").textContent = "Copy link"), 1500); };
}
function debounce(f, ms) { let t; return () => { clearTimeout(t); t = setTimeout(f, ms); }; }
function pull() { const m = { cc: "lb-cc", t: "lb-t", tone: "lb-tone", conf: "lb-conf", from: "lb-from", to: "lb-to", q: "lb-q", ent: "lb-ent" }; const prev = S.cc + "|" + S.t; Object.keys(m).forEach((k) => (S[k] = $(m[k]).value.trim())); update(prev !== S.cc + "|" + S.t); }

async function load() {
  const need = S.cc ? "cc" : S.t ? "t" : "";
  const key = need === "cc" ? S.cc : need === "t" ? S.t : "";
  if (!need) { ROWS = []; SRC = ""; return; }
  if (SRC === need + key) return;
  SRC = need + key;
  if (need === "t") { ROWS = (await J("labels_all/t_" + S.t + ".json")) || []; return; }
  const n = Math.min(IDX.cc[S.cc].chunks, 12), parts = await Promise.all(Array.from({ length: n }, (_, i) => J("labels_all/" + S.cc + "_" + i + ".json")));
  ROWS = [].concat.apply([], parts.filter(Boolean).map((p) => p)).map((r) => r.concat([S.cc]));
}
function match(r) {
  if (S.t && r[4] !== S.t) return false;
  if (S.tone && !TONE[S.tone](r[5])) return false;
  if (S.conf && r[7] !== S.conf) return false;
  if (S.from && r[0] < S.from) return false;
  if (S.to && r[0] > S.to) return false;
  if (S.q) { const h = (r[1] + " " + r[3]).toLowerCase(); if (S.q.toLowerCase().split(/\s+/).some((w) => w && h.indexOf(w) < 0)) return false; }
  if (S.ent) { const e = ";" + (r[8] || "").toLowerCase() + ";", w = S.ent.toLowerCase(); if (e.indexOf(w) < 0) return false; }
  return true;
}
function aggRows() { return AGG.rows.filter((r) => (!S.cc || r[0] === S.cc) && (!S.t || r[1] === S.t) && (!S.from || r[2] >= S.from) && (!S.to || r[2] <= S.to)); }
async function update(reload) {
  writeUrl(); SHOWN = 100;
  if (reload || !SRC) await load();
  FILT = ROWS.filter(match);
  const a = aggRows(), tot = a.reduce((s, r) => s + r[3], 0);
  const where = S.cc ? nm(S.cc) : S.t ? "the newest 3,000 " + S.t.replace(/_/g, " ") + " articles worldwide" : "";
  $("lb-sum").innerHTML = "<b>" + tot.toLocaleString() + "</b> labeled articles match the country, topic and date filters (exact, from the full archive). " + (where ? "Of the <b>" + ROWS.length.toLocaleString() + "</b> loaded from " + H(where) + ", <b>" + FILT.length.toLocaleString() + "</b> also match tone, confidence, text and entity filters." : "Pick a country or a topic to list articles; the trend and spike views below already cover everything.");
  trend(a); spikes(); entities(); await context(); compare(); exportBar(); list();
  $("lb-run").onclick = runSql;
}
function days() { return DAYS.filter((d) => (!S.from || d >= S.from) && (!S.to || d <= S.to)); }
function trend(a) {
  const ds = days(), n = {}, ts = {}; a.forEach((r) => { n[r[2]] = (n[r[2]] || 0) + r[3]; ts[r[2]] = (ts[r[2]] || 0) + r[4]; });
  if (!ds.length) { $("lb-trend").innerHTML = ""; return; }
  const W = 900, Ht = 200, L = 40, B = 24, mx = Math.max(1, ...ds.map((d) => n[d] || 0)), bw = (W - L - 10) / ds.length;
  let g = "";
  ds.forEach((d, i) => { const v = n[d] || 0, h = (v / mx) * (Ht - B - 14), x = L + i * bw; g += '<rect x="' + (x + 2).toFixed(1) + '" y="' + (Ht - B - h).toFixed(1) + '" width="' + Math.max(1, bw - 4).toFixed(1) + '" height="' + h.toFixed(1) + '" fill="var(--tint)" opacity=".75"><title>' + d + ": " + v.toLocaleString() + " articles" + (v ? ", mean tone " + (ts[d] / v).toFixed(2) : "") + "</title></rect>"; g += '<text x="' + (x + bw / 2).toFixed(1) + '" y="' + (Ht - 8) + '" text-anchor="middle" font-size="10" fill="var(--label2)">' + d.slice(5) + "</text>"; });
  let pts = ds.filter((d) => n[d]).map((d) => { const i = ds.indexOf(d), tn = ts[d] / n[d]; return [L + i * bw + bw / 2, 14 + (Ht - B - 28) * (1 - (tn + 5) / 10), tn]; });
  g += '<polyline fill="none" stroke="var(--orange)" stroke-width="2" points="' + pts.map((p) => p[0].toFixed(1) + "," + p[1].toFixed(1)).join(" ") + '"/>' + pts.map((p) => '<circle cx="' + p[0].toFixed(1) + '" cy="' + p[1].toFixed(1) + '" r="3" fill="var(--orange)"><title>mean tone ' + p[2].toFixed(2) + "</title></circle>").join("");
  g += '<text x="4" y="12" font-size="10" fill="var(--label2)">' + mx.toLocaleString() + '</text><text x="4" y="' + (Ht - B) + '" font-size="10" fill="var(--label2)">0</text>';
  $("lb-trend").innerHTML = '<h3 style="font:600 16px var(--font);margin:14px 0 4px">Articles per day' + (S.cc ? " · " + H(nm(S.cc)) : "") + (S.t ? " · " + H(S.t.replace(/_/g, " ")) : "") + '</h3><svg viewBox="0 0 ' + W + " " + Ht + '" style="width:100%;height:auto" role="img" aria-label="Articles per day, with mean tone as an orange line">' + g + '</svg><p class="m" style="margin:2px 0 0">Bars: articles. Orange line: mean tone (−5 to +5). Only days that have labeled data are shown. Day-to-day swings partly reflect how many articles the source archive holds for each day, not only what happened, and the labeler is still working through the archive.</p>';
}
function spikes() {
  const ds = DAYS; if (ds.length < 4) { $("lb-spk").innerHTML = ""; return; }
  const last = ds[ds.length - 1], base = ds.slice(0, -1), m = {}, tot = {};
  AGG.rows.forEach((r) => { tot[r[2]] = (tot[r[2]] || 0) + r[3]; if (S.t && r[1] !== S.t) return; const k = r[0] + "|" + r[1], o = m[k] || (m[k] = {}); o[r[2]] = r[3]; });
  const out = [];
  Object.keys(m).forEach((k) => { const o = m[k], p = base.map((d) => (o[d] || 0) / tot[d]), sum = base.reduce((a, d) => a + (o[d] || 0), 0), mean = p.reduce((a, b) => a + b, 0) / p.length, sd = Math.sqrt(p.reduce((a, b) => a + (b - mean) * (b - mean), 0) / Math.max(1, p.length - 1)), x = o[last] || 0, pl = x / tot[last]; if (sum < 20 || x < 5 || mean <= 0) return; const z = (pl - mean) / Math.max(sd, Math.sqrt((mean * (1 - mean)) / tot[last])); if (z >= 3 && pl / mean >= 2) out.push([k, x, mean * tot[last], z, pl / mean]); });
  out.sort((a, b) => b[3] - a[3]);
  $("lb-spk").innerHTML = '<h3 style="font:600 16px var(--font);margin:16px 0 4px">Unusual share on ' + last + "</h3>" + (out.length ? '<table><thead><tr><th>Country</th><th>Topic</th><th>Articles</th><th>Expected at its usual share</th><th>Times usual</th><th>Score</th></tr></thead><tbody>' + out.slice(0, 12).map((o) => { const p = o[0].split("|"); return '<tr style="cursor:pointer" data-c="' + p[0] + '" data-t="' + p[1] + '"><td>' + H(nm(p[0])) + "</td><td>" + H(p[1].replace(/_/g, " ")) + "</td><td>" + o[1] + "</td><td>" + o[2].toFixed(1) + "</td><td>×" + o[4].toFixed(1) + "</td><td>" + o[3].toFixed(1) + "</td></tr>"; }).join("") + "</tbody></table>" : '<p class="m">No country and topic stands out on the latest day.</p>') + '<p class="m" style="margin:2px 0 0">Daily totals in this archive vary a lot (from about 17,000 to 122,000 labeled articles a day, with some days missing), so raw counts would mislead. This compares each country and topic\'s share of that day\'s articles with its share on ' + base.length + " earlier day" + (base.length === 1 ? "" : "s") + ". It needs 5 or more articles, twice the usual share and a score of 3 or more. Very large multiples usually mean the archive's coverage of that country changed between days, not that events did. With so few baseline days it is a lead to check, not a finding. Click a row to open it.</p>";
  document.querySelectorAll("#lb-spk tr[data-c]").forEach((tr) => (tr.onclick = () => { S.cc = tr.dataset.c; S.t = tr.dataset.t; build($("lab-card")); update(true); $("lab-card").scrollIntoView({ behavior: "smooth", block: "start" }); }));
}
function entities() {
  const c = {}, dom = {}, co = {}, tl = {};
  FILT.forEach((r) => { const es = (r[8] || "").split(";").filter(Boolean); es.forEach((e) => (c[e] = (c[e] || 0) + 1)); dom[r[3]] = (dom[r[3]] || 0) + 1; if (S.ent) { tl[r[0]] = (tl[r[0]] || 0) + 1; es.forEach((e) => { if (e.toLowerCase().indexOf(S.ent.toLowerCase()) < 0) co[e] = (co[e] || 0) + 1; }); } });
  const top = (o, n) => Object.keys(o).sort((a, b) => o[b] - o[a]).slice(0, n);
  if (!FILT.length) { $("lb-ent-v").innerHTML = ""; return; }
  const chips = (o, n, attr) => top(o, n).map((e) => '<button type="button" class="lb-chip" data-' + attr + '="' + H(e) + '" style="margin:2px;padding:3px 9px;border-radius:999px;border:1px solid var(--sep);background:var(--fill);color:var(--label);font:13px var(--font);cursor:pointer">' + H(e) + " · " + o[e] + "</button>").join("");
  let h = '<h3 style="font:600 16px var(--font);margin:16px 0 4px">' + (S.ent ? "Entity: " + H(S.ent) : "Entities in these articles") + "</h3>";
  if (S.ent) h += '<p class="m" style="margin:0 0 4px">' + FILT.length + " articles, " + Object.keys(tl).length + " day(s): " + Object.keys(tl).sort().map((d) => d.slice(5) + " ×" + tl[d]).join(", ") + '.</p><p class="m" style="margin:0 0 4px">Appears together with:</p><div>' + (chips(co, 12, "e") || '<span class="m">nothing else is tagged on these articles</span>') + "</div>";
  else h += "<div>" + (chips(c, 20, "e") || '<span class="m">No entities are tagged on these articles.</span>') + "</div>";
  h += '<p class="m" style="margin:8px 0 2px">Top sources:</p><div>' + chips(dom, 8, "d") + '</div><p class="m" style="margin:6px 0 0">Entities are extracted by the same machine labeler and only some articles carry them. Click one to filter.</p>';
  $("lb-ent-v").innerHTML = h;
  document.querySelectorAll("#lb-ent-v .lb-chip").forEach((b) => (b.onclick = () => { if (b.dataset.e) { S.ent = b.dataset.e; $("lb-ent").value = S.ent; } else { S.q = b.dataset.d; $("lb-q").value = S.q; } update(false); }));
}
function slice(s, from, to) { const i0 = Math.round((Date.parse(from + "T00:00:00Z") - Date.parse(s.s + "T00:00:00Z")) / 864e5), i1 = Math.round((Date.parse(to + "T00:00:00Z") - Date.parse(s.s + "T00:00:00Z")) / 864e5); if (i0 < 0 || i1 >= s.v.length) return null; return s.v.slice(i0, i1 + 1); }
async function context() {
  const el = $("lb-ctx"); if (!S.cc) { el.innerHTML = ""; return; }
  if (!DL) DL = (await J("datalab.json")) || { series: {} };
  const ds = days(), from = ds[0], to = ds[ds.length - 1]; if (!from) { el.innerHTML = ""; return; }
  const rows = [];
  Object.keys(DL.series).forEach((k) => { const s = DL.series[k]; if (s.iso !== S.cc || k.indexOf(">") >= 0) return; const w = slice(s, from, to); if (!w) return; const i0 = Math.round((Date.parse(from + "T00:00:00Z") - Date.parse(s.s + "T00:00:00Z")) / 864e5), pre = s.v.slice(Math.max(0, i0 - 28), i0); const wm = w.reduce((a, b) => a + (b || 0), 0) / w.length, pm = pre.length ? pre.reduce((a, b) => a + (b || 0), 0) / pre.length : null; rows.push([s.l, wm, pm, s.u]); });
  if (!SITE) SITE = (await J("news_data.json")) || { rows: [] };
  const site = SITE.rows.filter((r) => r[3] === nm(S.cc) && r[0] >= from && r[0] <= to && r[1] !== "Labeled");
  let h = '<h3 style="font:600 16px var(--font);margin:16px 0 4px">Other Argos data for ' + H(nm(S.cc)) + ", " + from + " to " + to + "</h3>";
  h += rows.length ? '<table><thead><tr><th>Series</th><th>Average in this window</th><th>Average, 28 days before</th></tr></thead><tbody>' + rows.map((r) => "<tr><td>" + H(r[0]) + "</td><td>" + r[1].toFixed(2) + "</td><td>" + (r[2] == null ? "no earlier data" : r[2].toFixed(2)) + "</td></tr>").join("") + "</tbody></table>" : '<p class="m">No other Argos series covers this country in this window (most start after the labeled articles do).</p>';
  h += '<p class="m" style="margin:6px 0 0">' + (site.length ? site.length + " site news items from the hourly feeds fall in the same window: " + site.slice(0, 4).map((r) => '<a href="' + H(r[6]) + '" rel="noopener noreferrer">' + H(String(r[4]).slice(0, 70)) + "</a>").join("; ") + "." : "No hourly-feed news items fall in this window yet, so the feeds and the labeled batch do not overlap. Series are matched by country and dates only; a match does not prove a link.") + "</p>";
  el.innerHTML = h;
}
function compare() {
  const el = $("lb-cmp"), cs = Object.keys(IDX.cc).sort((a, b) => nm(a).localeCompare(nm(b)));
  let h = '<h3 style="font:600 16px var(--font);margin:16px 0 4px">Compare two countries</h3><div class="ctl"><select id="lb-ca" aria-label="First country">' + opts(cs.map((c) => [c, nm(c)]), S.cc, "Choose country") + '</select><select id="lb-cb" aria-label="Second country">' + opts(cs.map((c) => [c, nm(c)]), S.cmp, "Choose country") + "</select></div>";
  if (S.cc && S.cmp) {
    const mix = (c) => { const o = {}, ton = { n: 0, s: 0 }; AGG.rows.forEach((r) => { if (r[0] !== c) return; o[r[1]] = (o[r[1]] || 0) + r[3]; ton.n += r[3]; ton.s += r[4]; }); return [o, ton]; };
    const A = mix(S.cc), B = mix(S.cmp), ta = A[1].n || 1, tb = B[1].n || 1;
    const rs = TOPICS.map((t) => [t, ((A[0][t] || 0) / ta) * 100, ((B[0][t] || 0) / tb) * 100]).sort((x, y) => Math.abs(y[1] - y[2]) - Math.abs(x[1] - x[2]));
    h += '<table><thead><tr><th>Topic</th><th>' + H(nm(S.cc)) + " share</th><th>" + H(nm(S.cmp)) + " share</th><th>Gap (points)</th></tr></thead><tbody>" + rs.slice(0, 10).map((r) => "<tr><td>" + H(r[0].replace(/_/g, " ")) + "</td><td>" + r[1].toFixed(1) + "%</td><td>" + r[2].toFixed(1) + "%</td><td>" + (r[1] - r[2] > 0 ? "+" : "") + (r[1] - r[2]).toFixed(1) + "</td></tr>").join("") + "</tbody></table><p class=\"m\" style=\"margin:4px 0 0\">" + H(nm(S.cc)) + ": " + A[1].n.toLocaleString() + " articles, mean tone " + (A[1].s / ta).toFixed(2) + ". " + H(nm(S.cmp)) + ": " + B[1].n.toLocaleString() + " articles, mean tone " + (B[1].s / tb).toFixed(2) + ". Shares are of each country's own labeled coverage, so size differences do not distort the comparison.</p>";
  } else h += '<p class="m">Pick the first country in the filters above, or here, and a second one to see how their coverage differs.</p>';
  el.innerHTML = h;
  $("lb-ca").onchange = () => { S.cc = $("lb-ca").value; build($("lab-card")); update(true); };
  $("lb-cb").onchange = () => { S.cmp = $("lb-cb").value; update(false); };
}
function csvCell(v) { v = String(v == null ? "" : v); return /[",\n]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v; }
function save(name, type, text) { const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob([text], { type })); a.download = name; document.body.appendChild(a); a.click(); setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 500); }
async function uuid5(name) {
  const ns = "6ba7b811-9dad-11d1-80b4-00c04fd430c8".replace(/-/g, "").match(/../g).map((x) => parseInt(x, 16)), nb = Array.from(new TextEncoder().encode(name)), d = new Uint8Array(await crypto.subtle.digest("SHA-1", new Uint8Array(ns.concat(nb)))).slice(0, 16);
  d[6] = (d[6] & 15) | 80; d[8] = (d[8] & 63) | 128; const x = Array.from(d, (b) => b.toString(16).padStart(2, "0")).join(""); return x.slice(0, 8) + "-" + x.slice(8, 12) + "-" + x.slice(12, 16) + "-" + x.slice(16, 20) + "-" + x.slice(20);
}

let SQLJS = null;
function loadSql() { return SQLJS || (SQLJS = new Promise((ok, no) => { const t = document.createElement("script"); t.src = "vendor/sqljs/sql-wasm.js"; t.onload = () => window.initSqlJs({ locateFile: (f) => "vendor/sqljs/" + f }).then(ok, no); t.onerror = () => no(new Error("SQL library not found")); document.head.appendChild(t); })); }
async function runSql() {
  const m = $("lb-sqlm"), out = $("lb-sqlr"), q = $("lb-sql").value.trim();
  if (!/^(select|with)\b/i.test(q) || /;\s*\S/.test(q)) { m.textContent = "Only a single SELECT (or WITH) query is allowed."; return; }
  m.textContent = "Running…";
  try {
    const SQL = await loadSql(), db = new SQL.Database();
    db.run("CREATE TABLE articles(date TEXT, headline TEXT, url TEXT, source TEXT, topic TEXT, tone INTEGER, subtype TEXT, confidence TEXT, entities TEXT, country TEXT); CREATE TABLE daily(country TEXT, topic TEXT, date TEXT, n INTEGER, tone_sum INTEGER);");
    db.run("BEGIN"); let st = db.prepare("INSERT INTO articles VALUES (?,?,?,?,?,?,?,?,?,?)"); FILT.slice(0, 50000).forEach((r) => st.run([r[0], r[1], "https://" + r[2], r[3], r[4], r[5], r[6] || "", r[7] || "", r[8] || "", r[9] || S.cc || ""])); st.free();
    st = db.prepare("INSERT INTO daily VALUES (?,?,?,?,?)"); AGG.rows.forEach((r) => st.run(r)); st.free(); db.run("COMMIT");
    const t0 = performance.now(), res = db.exec(q); db.close();
    if (!res.length) { m.textContent = "No rows."; out.innerHTML = ""; return; }
    const r = res[0]; m.textContent = r.values.length.toLocaleString() + " row" + (r.values.length === 1 ? "" : "s") + " in " + Math.round(performance.now() - t0) + " ms" + (r.values.length > 500 ? " (first 500 shown)" : "");
    out.innerHTML = "<table><thead><tr>" + r.columns.map((c) => "<th>" + H(c) + "</th>").join("") + "</tr></thead><tbody>" + r.values.slice(0, 500).map((v) => "<tr>" + v.map((x) => "<td>" + H(x) + "</td>").join("") + "</tr>").join("") + "</tbody></table>";
  } catch (e) { m.textContent = "Error: " + e.message; }
}
function exportBar() {
  $("lb-exp").innerHTML = '<span class="m">Take these ' + FILT.length.toLocaleString() + " articles with you:</span>" + ["CSV", "JSON", "STIX 2.1"].map((f) => '<button type="button" data-f="' + f + '"' + (FILT.length ? "" : " disabled") + ">" + f + "</button>").join("");
  document.querySelectorAll("#lb-exp button").forEach((b) => (b.onclick = async () => {
    const rs = FILT.slice(0, 5000), stamp = new Date().toISOString().slice(0, 10), base = "argos-labeled-" + (S.cc || "world") + (S.t ? "-" + S.t : "") + "-" + stamp;
    const obj = rs.map((r) => ({ date: r[0], headline: r[1], url: "https://" + r[2], source: r[3], topic: r[4], tone: r[5], subtype: r[6] || "", confidence: r[7] || "", entities: r[8] || "", country: r[9] || S.cc || "" }));
    if (b.dataset.f === "CSV") save(base + ".csv", "text/csv", "date,headline,url,source,topic,tone,subtype,confidence,entities,country\n" + obj.map((o) => Object.keys(o).map((k) => csvCell(o[k])).join(",")).join("\n"));
    else if (b.dataset.f === "JSON") save(base + ".json", "application/json", JSON.stringify({ note: "Machine-labeled news from Argos Sentinel; labels may be wrong.", filters: S, articles: obj }, null, 1));
    else {
      const now = new Date().toISOString().replace(/\.\d+Z$/, ".000Z"), objs = [];
      for (const o of obj) { const uid = "url--" + (await uuid5(o.url)); objs.push({ type: "url", spec_version: "2.1", id: uid, value: o.url }); objs.push({ type: "note", spec_version: "2.1", id: "note--" + (await uuid5("note:" + o.url)), created: now, modified: now, content: o.headline + " [machine-labeled by Argos Sentinel: topic " + o.topic + ", tone " + o.tone + ", confidence " + (o.confidence || "n/a") + "; may be wrong]", authors: ["Argos Sentinel machine labeler"], object_refs: [uid], labels: ["topic:" + o.topic] }); }
      save(base + ".stix.json", "application/json", JSON.stringify({ type: "bundle", id: "bundle--" + (await uuid5("bundle:" + base + now)), objects: objs }));
    }
  }));
}
function list() {
  const el = $("lb-res"), more = $("lb-more");
  if (!SRC) { el.innerHTML = ""; more.textContent = ""; return; }
  const rs = FILT.slice(0, SHOWN);
  el.innerHTML = rs.length ? '<table><thead><tr><th>Date</th><th>Topic</th><th>Tone</th><th>Confidence</th><th>Headline</th><th>Source</th></tr></thead><tbody>' + rs.map((r) => "<tr><td>" + H(r[0]) + "</td><td>" + H(String(r[4]).replace(/_/g, " ")) + (r[6] ? " · " + H(r[6]) : "") + '</td><td style="color:' + (r[5] < 0 ? "var(--red)" : r[5] > 0 ? "var(--green)" : "var(--label2)") + '">' + (r[5] > 0 ? "▲ +" : r[5] < 0 ? "▼ " : "– ") + r[5] + '</td><td style="color:' + (CONFC[r[7]] || "var(--label2)") + '">' + H(r[7] || "n/a") + '</td><td><a href="https://' + H(r[2]) + '" rel="noopener noreferrer" target="_blank">' + H(r[1]) + "</a>" + (r[8] ? '<div class="m" style="margin:0">' + H(r[8].split(";").join(", ")) + "</div>" : "") + "</td><td>" + H(r[3]) + "</td></tr>").join("") + "</tbody></table>" : '<p class="m">No loaded articles match these filters.</p>';
  more.innerHTML = FILT.length > SHOWN ? '<button type="button" id="lb-moreb">Show 100 more</button> <span class="m">Showing ' + SHOWN + " of " + FILT.length.toLocaleString() + "</span>" : "";
  if ($("lb-moreb")) $("lb-moreb").onclick = () => { SHOWN += 100; list(); };
}
async function init() {
  const card = sec(); if (!card) return;
  readUrl();
  [IDX, AGG] = await Promise.all([J("labels_all/index.json"), J("labels_all/agg.json")]);
  if (!IDX || !AGG || !AGG.rows) { card.innerHTML = '<p class="m">The labeled archive is not available here. It lives on the PC that builds Argos and is not published, so this section works on the local server only.</p>'; return; }
  DAYS = Array.from(new Set(AGG.rows.map((r) => r[2]))).sort();
  build(card); update(true);
}
init();
})();
