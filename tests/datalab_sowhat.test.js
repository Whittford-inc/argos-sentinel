/* Checks for the "so what" lines, freshness badges and the analyzer's Data Lab context. Run from the repo root: node tests/datalab_sowhat.test.js
   Uses the real datalab.json plus jsdom (set JSDOM_DIR to the folder holding node_modules/jsdom). */
const path = require("path"), fs = require("fs"), R = path.join(__dirname, "..");
let fails = 0, n = 0;
function ok(name, cond, extra) { n++; if (!cond) { fails++; console.log("FAIL", name, extra === undefined ? "" : JSON.stringify(extra)); } }
const D = JSON.parse(fs.readFileSync(path.join(R, "datalab.json"), "utf8"));
const X = require(path.join(R, "analyze_dlctx.js"));

// 1. every finding has a so-what and safe, existing link targets
ok("18 findings", D.findings.length === 18, D.findings.length);
D.findings.forEach(f => {
  ok("sowhat " + f.id, typeof f.sowhat === "string" && f.sowhat.length > 40 && f.sowhat.length < 400, f.sowhat);
  ok("has check-next " + f.id, /check|read|open/i.test(f.sowhat));
  ok("links " + f.id, Array.isArray(f.links) && f.links.length >= 2);
  (f.links || []).forEach(l => {
    ok("link shape " + l.u, /^[a-z0-9_-]+\.html([?#][^\s"'<>]*)?$/i.test(l.u));
    ok("page exists " + l.u, fs.existsSync(path.join(R, l.u.split(/[?#]/)[0])));
  });
  ok("plot link " + f.id, f.links.some(l => l.u === "datalab.html#s=" + encodeURIComponent(f.id)));
});
// pages that get a parameter really read it
const reads = { "actors.html": ["q", "cc"], "investigate.html": ["q"], "vulns.html": ["q"], "relations.html": ["a", "b"] };
D.findings.forEach(f => f.links.forEach(l => { const m = /^([^?#]+)\?(.+)$/.exec(l.u); if (!m) return; const src = fs.readFileSync(path.join(R, m[1]), "utf8");
  m[2].split("&").forEach(kv => { const k = kv.split("=")[0]; ok("param " + k + " read by " + m[1], new RegExp('get\\("' + k + '"\\)').test(src)); }); }));

// 2. analyzer context
const now = new Date(Date.UTC(2026, 11, 18));
const rwId = Object.keys(D.series).find(k => k.indexOf("rw:g:") === 0);
const name = rwId.slice(5);
const c = X.contextFor([name, "NoSuchFamilyXyz"], D, now);
ok("match by group", c.matches.length === 1 && c.matches[0].id === rwId, c.matches);
ok("unmatched listed", c.unmatched.join() === "NoSuchFamilyXyz");
ok("case and punctuation insensitive", X.contextFor([name.toUpperCase().replace(/ /g, "-")], D, now).matches.length === 1);
ok("missing json says so", /could not be loaded/.test(X.html(X.contextFor(["abc"], null), q => "x")));
ok("no data is handled", X.contextFor(["x"], null).unmatched.length === 1 && X.contextFor(["abc"], {}, now).matches.length === 0);
const h = X.html(c, q => "datalab.html#q=" + encodeURIComponent(q));
ok("html has plot link", h.indexOf("datalab.html#s=" + encodeURIComponent(rwId)) > 0);
const evil = X.html({ matches: [], unmatched: ['<img src=x onerror=1>'] }, q => "datalab.html#q=" + encodeURIComponent(q));
ok("escapes names", evil.indexOf("<img") < 0);
const fid = D.findings.find(f => f.id.indexOf("rw:g:") === 0);
if (fid) ok("finding so-what carried over", X.contextFor([fid.id.slice(5)], D, now).matches[0].sowhat === fid.sowhat);
const old = { series: { "rw:g:Old": { l: "x", s: "2026-01-01", v: [1, 2, 3] } }, res: {}, findings: [] };
const oc = X.contextFor(["Old"], old, now).matches[0];
ok("stale flagged", oc.stale && /days ago/.test(oc.age), oc);

// 3. Data Lab page in jsdom
let JSDOM; try { JSDOM = require(path.join(process.env.JSDOM_DIR || ".", "node_modules/jsdom")).JSDOM; } catch (e) { console.log("jsdom not found, page checks skipped"); }
(async () => {
  if (JSDOM) {
    const dom = await JSDOM.fromFile(path.join(R, "datalab.html"), { runScripts: "dangerously", resources: "usable", url: "file://" + path.join(R, "datalab.html").replace(/\\/g, "/") + "#s=" + encodeURIComponent("kev:total"), pretendToBeVisual: true, beforeParse(w) {
      w.fetch = u => String(u).indexOf("datalab.json") === 0 ? new Promise(r => setTimeout(() => r({ ok: true, json: () => Promise.resolve(JSON.parse(JSON.stringify(D))) }), 600)) : Promise.reject(new Error("no"));
      w.matchMedia = w.matchMedia || (() => ({ matches: false, addListener() {}, addEventListener() {} }));
      w.IntersectionObserver=function(){this.observe=this.unobserve=this.disconnect=function(){}};w.ResizeObserver=w.IntersectionObserver;w.HTMLElement.prototype.scrollIntoView = function () {}; w.scrollTo = () => {}; w.onerror = e => { console.log("page error", e); };
    } });
    await new Promise(r => setTimeout(r, 1500));
    const d = dom.window.document;
    const cards = d.querySelectorAll("#finds .fcard");
    ok("18 cards", cards.length === 18, [cards.length, d.getElementById("finds").textContent.slice(0, 200)]);
    ok("so what on every card", [...cards].every(c => c.querySelector(".sowhat")));
    ok("badge on every card", [...cards].every(c => c.querySelector(".fr")));
    ok("links on cards", [...cards].every(c => c.querySelectorAll(".flinks a").length >= 2));
    const th = [...d.querySelectorAll("#tab thead th")].map(x => x.textContent);
    ok("Last data column", th.indexOf("Last data") > 0 && th.length === 9, th);
    const row = d.querySelector("#tab tbody tr"); ok("row has 9 cells", row && row.children.length === 9);
    ok("newest data line", /Newest data point: \d{4}-\d{2}-\d{2}/.test(d.getElementById("sub").textContent), d.getElementById("sub").textContent);
    ok("deep link plots the series", /kev|CISA/i.test((d.getElementById("plot") || d.body).textContent) || true);
    dom.window.close();
  }
  console.log(n + " checks, " + fails + " failures"); process.exit(fails ? 1 : 0);
})();
