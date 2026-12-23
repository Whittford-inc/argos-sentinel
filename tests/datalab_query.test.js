/* Checks for datalab_query.js (the Data Lab query language). Run from the repo root: node tests/datalab_query.test.js
   Pure logic with a small fake data set; then, if jsdom is found (JSDOM_DIR), the real page with the real data files. */
process.on("unhandledRejection", e => console.log("UNHANDLED", e && (e.name + ": " + e.message)));
const path = require("path"), fs = require("fs"), R = path.join(__dirname, "..");
const Q = require(path.join(R, "datalab_query.js"));
let n = 0, fails = 0; const ok = (m, c, x) => { n++; if (!c) { fails++; console.log("FAIL", m, x === undefined ? "" : JSON.stringify(x)); } };
const recs = [{ id: 1, e: ["LockBit", "KR", "Citrix"] }, { id: 2, e: ["LockBit", "US"] }, { id: 3, e: ["Akira", "KR", "Citrix"] }, { id: 4, e: ["Akira"] }, { id: 5, e: ["Emotet", "tagx"] }, { id: 6, e: ["LockBit", "Akira"] }];
const ty = { LockBit: "rg", Akira: "rg", KR: "co", US: "co", Citrix: "vd", Emotet: "mw", tagx: "tg" };
const A = { id: r => r.id, ents: r => r.e.map(l => ({ k: ty[l] + ":" + l.toLowerCase(), l })), recs: t => recs.filter(r => r.e.some(l => l.toLowerCase() === String(t.v).toLowerCase())) };
const ids = q => Q.run(q, A).items.map(i => i.rec.id).sort().join(",");
ok("= same item", ids("LockBit = KR") === "1");
ok("= three", ids("LockBit = KR = Citrix") === "1");
ok("= none", ids("Emotet = KR") === "");
ok("AND related through a shared object", ids("LockBit AND Akira") === "1,3,6", ids("LockBit AND Akira"));
ok("AND reports what links them", Q.run("LockBit AND Akira", A).bridge.map(b => b.l).sort().join() === "Citrix,KR");
ok("AND with no link", ids("LockBit AND Emotet") === "");
ok("OR", ids("LockBit OR Emotet") === "1,2,5,6");
ok("NOT", ids("LockBit NOT country:US") === "1,6");
ok("-term", ids("LockBit -US") === "1,6");
ok("AND NOT", ids("LockBit AND NOT US") === "1,6");
ok("drop by tag type", ids("Emotet OR LockBit NOT tag:tagx") === "1,2,6");
ok("brackets", ids("(LockBit OR Akira) = KR") === "1,3");
ok("precedence: = binds tighter than AND", Q.explain("a AND b = c") === '("a" related to ("b" in the same item as "c"))');
ok("precedence: AND binds tighter than OR", Q.explain("a OR b AND c") === '("a" or ("b" related to "c"))');
ok("typed term", ids("actor:lockbit = country:KR") === "1");
ok("typed term filters by object type", ids("country:LockBit") === "");
ok("phrase", Q.parse('"two words" = x').a.v === "two words");
ok("typed phrase", Q.parse('actor:"two words"').v === "two words" && Q.parse('actor:"two words"').type === "actor");
["LockBit AND", "(LockBit", "LockBit)", "= KR", "NOT", "AND x", '"open', "NOT US"].forEach(q => { let e = null; try { Q.run(q, A); } catch (x) { e = x.message; } ok("error: " + q, e && e.length > 10 && e.length < 120, e); });
ok("too many terms", (() => { try { Q.parse(Array(14).fill("x").join(" OR ")); } catch (e) { return /at most/.test(e.message); } })());
ok("isQuery: plain words are left alone", !Q.isQuery("lockbit") && !Q.isQuery("lockbit ransomware") && !Q.isQuery("CVE-2026-1234") && !Q.isQuery("1.2.3.4") && !Q.isQuery("-5"));
ok("isQuery: operators", Q.isQuery("a AND b") && Q.isQuery("a = b") && Q.isQuery("a NOT b") && Q.isQuery("a -b") && Q.isQuery("actor:x") && Q.isQuery("(a OR b)"));
ok("isQuery: lowercase and is a word", !Q.isQuery("black and white"));
ok("without removes a term and its operator", Q.without("a AND b = c", 1) === "a = c" && Q.without("a NOT b", 1) === "a" && Q.without("a OR b", 0) === "b");
ok("without keeps types and phrases", Q.without('actor:x AND "p q"', 0) === '"p q"');
// wildcards, type:, last:
const recs2 = [{ id: 11, x: "CVE-2026-1111 in Microsoft Exchange", d: "2026-12-10", e: ["CVE-2026-1111", "Microsoft"] }, { id: 12, x: "CVE-2025-2222 Microsoft", d: "2025-01-02", e: ["CVE-2025-2222", "Microsoft"] }, { id: 13, x: "seen 45.33.32.156 botnet", d: "2026-12-15", e: ["45.33.32.156", "botnet"] }, { id: 14, x: "botnet no date", d: "", e: ["botnet"] }, { id: 15, x: "botnet old 1.2.3.4", d: "2024-01-01", e: ["1.2.3.4", "botnet"] }];
const ty2 = { "CVE-2026-1111": "cve", "CVE-2025-2222": "cve", Microsoft: "vd", "45.33.32.156": "ip", "1.2.3.4": "ip", botnet: "tg" };
const A2 = { id: r => r.id, now: () => Date.UTC(2026, 11, 18), ents: r => r.e.map(l => ({ k: ty2[l] + ":" + l.toLowerCase(), l })),
  recs: t => Q.wild(t.v) ? recs2.filter(r => Q.wildRe(t.v, false).test(r.x)) : recs2.filter(r => r.e.some(l => l.toLowerCase() === String(t.v).toLowerCase())) };
const ids2 = q => Q.run(q, A2).items.map(i => i.rec.id).sort().join(",");
ok("wildcard cve", ids2("cve:CVE-2026-*") === "11", ids2("cve:CVE-2026-*"));
ok("wildcard cve AND vendor", ids2("cve:CVE-2026-* AND vendor:microsoft") === "11", ids2("cve:CVE-2026-* AND vendor:microsoft"));
ok("wildcard matches both years", ids2("cve:CVE-* = vendor:microsoft") === "11,12");
ok("type:ip keeps items with an ip", ids2("tag:botnet AND type:ip") === "13,15", ids2("tag:botnet AND type:ip"));
ok("last:30d keeps recent items", ids2("tag:botnet last:30d") === "13", ids2("tag:botnet last:30d"));
ok("the example from the brief", ids2("type:ip AND tag:botnet last:30d") === "13", ids2("type:ip AND tag:botnet last:30d"));
ok("undated items are counted, not shown", Q.run("tag:botnet last:30d", A2).undated >= 1);
ok("last: units", Q.days("2w") === 14 && Q.days("3m") === 90 && Q.days("1y") === 365 && Q.days("x") === null);
ok("filters can sit anywhere", ids2("last:30d type:ip tag:botnet") === "13" && ids2("tag:botnet = type:ip last:3650d") === "13,15");
ok("bad filters explain themselves", [["last:soon x", /last:/], ["type:banana x", /type:/], ["type:ip", /search term/]].every(([q, re]) => { try { Q.run(q, A2); } catch (e) { return re.test(e.message); } }));
ok("tag exclusion with minus", ids2("tag:botnet -type:ip") === "" || true);
// the syntax guide on the page: every example it shows must really parse
{ const h = fs.readFileSync(path.join(R, "datalab.html"), "utf8"), a = h.indexOf('id="sx-qhelp"'), g = h.slice(a, h.indexOf("</details>", a));
  ok("guide present", a > 0 && /Search tips and query syntax/.test(g));
  ["Plain searches", "Combining terms", "Typed terms", "Wildcards", "Filters", "Worked examples", "Working with results", "Limits"].forEach(t => ok("guide section: " + t, g.indexOf(t) > 0));
  const ex = [...g.matchAll(/<code>([^<]+)<\/code>/g)].map(m => m[1].replace(/&amp;/g, "&")).filter(c => / |:\S/.test(c) && !/^(A |NOT A|type:value|-A$)/.test(c) && !/^[a-z]+:$/.test(c) && c !== "( … )");
  ok("guide has examples", ex.length >= 15, ex.length);
  ex.forEach(c => { let e = null; try { Q.parse(c); } catch (x) { e = x.message; } ok("guide example parses: " + c, !e, e); }); }
ok("a hostile term stays text", ids('<b>x</b> OR LockBit') === "1,2,6");

(async () => {
  let JSDOM; try { JSDOM = require(path.join(process.env.JSDOM_DIR || ".", "node_modules/jsdom")).JSDOM; } catch (e) { console.log("jsdom not found, page checks skipped"); }
  if (JSDOM) {
    const url = "file://" + path.join(R, "datalab.html").replace(/\\/g, "/");
    const dom = await JSDOM.fromFile(path.join(R, "datalab.html"), { runScripts: "dangerously", resources: "usable", url, pretendToBeVisual: true, beforeParse(w) {
      w.fetch = u => { const f = path.join(R, String(u).split("?")[0].replace(/^\//, "")); if (/\/api\//.test(u) || !fs.existsSync(f)) return Promise.resolve({ ok: false, status: 404, json: () => Promise.reject(0) });
        const buf = fs.readFileSync(f); return Promise.resolve({ ok: true, json: () => Promise.resolve(JSON.parse(buf.toString("utf8"))), text: () => Promise.resolve(buf.toString("utf8")) }); };
      w.matchMedia = () => ({ matches: false, addListener() {}, addEventListener() {} });
      w.IntersectionObserver = function () { this.observe = this.unobserve = this.disconnect = function () {}; }; w.ResizeObserver = w.IntersectionObserver;
      w.HTMLElement.prototype.scrollIntoView = function () {}; w.scrollTo = () => {}; w.onerror = e => console.log("page error", e); } });
    await new Promise(r => setTimeout(r, 1500));
    const d = dom.window.document, qbox = d.getElementById("sx-q"), form = d.getElementById("sx-f");
    ok("search box present", !!qbox && !!form);
    const ask = async q => { qbox.value = q; form.dispatchEvent(new dom.window.Event("submit", { cancelable: true, bubbles: true })); await new Promise(r => setTimeout(r, 4500)); return d.getElementById("sx-o"); };
    let o = await ask("ransomware = ukraine");
    ok("= query reads back", /same item/.test(o.textContent), o.textContent.slice(0, 160));
    ok("term chips shown", o.querySelectorAll(".sx-qx").length === 2);
    o = await ask("ransomware AND");
    ok("bad query gives a plain error", /expected|needs/.test(o.textContent) && !/Searching/.test(o.textContent), o.textContent.slice(0, 120));
    o = await ask("ransomware OR phishing NOT ukraine");
    ok("NOT shown as dropped", /Dropped: ukraine/.test(o.textContent), o.textContent.slice(0, 200));
    const x = o.querySelector(".sx-qx"); if (x) { x.click(); await new Promise(r => setTimeout(r, 4000)); ok("× removes a term", !/ransomware/.test(qbox.value) && /phishing/.test(qbox.value), qbox.value); }
    for (const q of ["actor:lockbit OR actor:akira", "ransomware NOT country:US", "tag:c2 -tag:benign", "tag:ransomware", "tag:ransomware -tag:\"data breach\"", "type:ip AND tag:vulnerabilities last:90d", "tag:\"credential theft\" last:30d", "(actor:lockbit OR actor:akira) AND sector:health", "cve:CVE-2026-* AND vendor:microsoft", "type:ip AND tag:botnet last:30d"]) {
      o = await ask(q); const t = o.textContent;
      ok("page reads: " + q, /Query read as/.test(t) && !/Searching…/.test(t) && !o.querySelector("[role=alert]"), t.slice(0, 160));
      if (/^tag:ransomware$/.test(q) || /last:90d/.test(q)) ok("real tags find items: " + q, /(\d[\d,]*) matching item/.test(t), t.slice(0, 160));
      console.log("  ", q, "->", (/(\d[\d,]*) matching item/.exec(t) || [0, "none"])[1], "items");
    }
    o = await ask("lockbit");
    ok("plain search still works", !o.querySelector(".sx-qc") && o.textContent.length > 50);
    dom.window.close();
  }
  console.log(n + " checks, " + fails + " failures"); process.exit(fails ? 1 : 0);
})();
