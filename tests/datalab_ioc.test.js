/* Tests for the ARGOS-Data tagged-indicator patch in datalab_search.js and the block list in datalab_fidelity.js.
   Run from the repo root:  node tests/datalab_ioc.test.js   (needs jsdom; set JSDOM_DIR to the folder that holds node_modules/jsdom)
   Loads the real datalab.html in jsdom with a resource loader that reads from disk (no server needed). Needs data/ioc_tag_index.json; the shard check is skipped when data/ioc_tags/ is absent. */
const path = require("path"), fs = require("fs"), R = path.join(__dirname, "..");
let JD; try { JD = require("jsdom"); } catch (e) { JD = require(path.join(process.env.JSDOM_DIR || path.join(process.env.HOME || "", "t"), "node_modules", "jsdom")); }
const { JSDOM } = JD, http = require("http");
let fails = 0, n = 0; function ok(name, cond, extra) { n++; if (!cond) { fails++; console.log("FAIL", name, extra === undefined ? "" : (typeof extra === "string" ? extra : JSON.stringify(extra).slice(0, 300))); } }
const sleep = ms => new Promise(r => setTimeout(r, ms));
const MIME = { ".js": "text/javascript", ".css": "text/css", ".html": "text/html", ".json": "application/json" };
const srv = http.createServer((rq, rs) => { const u = decodeURIComponent(rq.url.split("?")[0].split("#")[0]).replace(/^\//, ""), f = path.join(R, u); if (!f.startsWith(R) || !fs.existsSync(f) || !fs.statSync(f).isFile()) { rs.writeHead(404); rs.end(); return; } rs.writeHead(200, { "content-type": MIME[path.extname(f)] || "application/octet-stream" }); rs.end(fs.readFileSync(f)); });
const errs = [];
(async () => {
  await new Promise(r => srv.listen(0, "127.0.0.1", r)); const PORT = srv.address().port, BASE = "http://127.0.0.1:" + PORT + "/";
  const dom = await JSDOM.fromURL(BASE + "datalab.html", { runScripts: "dangerously", resources: "usable", pretendToBeVisual: true, beforeParse(w) {
    w.TextEncoder = TextEncoder; w.TextDecoder = TextDecoder; Object.defineProperty(w, "crypto", { value: require("crypto").webcrypto, configurable: true });
    w.HTMLElement.prototype.scrollIntoView = function () { }; w.IntersectionObserver = w.ResizeObserver = class { observe() { } unobserve() { } disconnect() { } }; w.matchMedia = w.matchMedia || (() => ({ matches: false, addListener() { }, addEventListener() { } })); w.HTMLCanvasElement.prototype.getContext = function () { return null };
    w.fetch = u => { u = String(u).replace(BASE, "").split("?")[0]; const f = path.join(R, u); if (!/^api\//.test(u) && fs.existsSync(f)) { const t = fs.readFileSync(f, "utf8"); return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(JSON.parse(t)), text: () => Promise.resolve(t) }); } return Promise.resolve({ ok: false, status: 404, json: () => Promise.reject(0) }); };
    w.addEventListener("error", e => errs.push(e.message)); w.console.error = (...a) => errs.push(a.join(" ")); w.console.log = w.console.warn = () => { };
  } });
  const w = dom.window; await sleep(4000); const X = w.__sx, AF = w.AF;
  ok("exports present", X && typeof X.iocLinks === "function" && typeof X.ioShard === "function" && AF && AF.BLOCK);
  const I = JSON.parse(fs.readFileSync(path.join(R, "data/ioc_tag_index.json"), "utf8")), M = JSON.parse(fs.readFileSync(path.join(R, "data/ioc_tags_meta.json"), "utf8"));
  const D = { ioct: I, iocm: M, ioctRow: null };
  /* shard function */
  ok("ioShard FNV-1a vectors", X.ioShard("") === "c5" && X.ioShard("a") === "2c", [X.ioShard(""), X.ioShard("a")]);
  const sd = path.join(R, "data/ioc_tags"); if (fs.existsSync(sd)) { let bad = 0, t = 0; fs.readdirSync(sd).slice(0, 30).forEach(f => { const rows = JSON.parse(fs.readFileSync(path.join(sd, f), "utf8")); Object.keys(rows).slice(0, 25).forEach(k => { t++; if (X.ioShard(k) !== f.slice(0, 2)) bad++; }); }); ok("ioShard matches real shard files", bad === 0 && t > 100, [bad, t]); } else console.log("skip: data/ioc_tags missing");
  /* ioName */
  const a1 = X.ioName(D, ["apt28"]); ok("ioName finds actor", a1 && a1.a && a1.a.name === "APT28");
  ok("ioName by ATT&CK id", (X.ioName(D, ["G0007"]) || {}).a && X.ioName(D, ["G0007"]).a.name === "APT28");
  ok("ioName ignores unknown and empty", X.ioName(D, ["zzzz-not-a-name", "", null]) === null);
  ok("ioName never throws on prototype names", X.ioName(D, ["constructor", "__proto__", "toString"]) === null);
  ["cobalt", "silence", "inc", "net", "tor", "chaos", "android", "linux", "eclipse", "tempest", "azur"].forEach(nm => ok("ioName skips block-listed word " + nm, X.ioName(D, [nm]) === null));
  ok("block list is exposed and documented", Object.keys(AF.BLOCK).length === 11 && ["rg:inc", "rg:azur", "rg:eclipse", "rg:tempest", "mw:net", "mw:tor", "ac:cobalt", "ac:silence", "lm:chaos", "vd:android", "vd:linux"].every(k => k in AF.BLOCK));
  ok("AF.blocked", AF.blocked("Cobalt") && AF.blocked("Linux") && !AF.blocked("Cobalt Strike") && !AF.blocked("Lazarus Group"));
  /* AF.resolve block list */
  const set = { "rg:inc": { k: "rg:inc", l: "Inc", m: "Inc" }, "ac:silence": { k: "ac:silence", l: "Silence", m: "Silence" }, "vd:linux": { k: "vd:linux", l: "Linux", m: "Linux" }, "ac:apt28": { k: "ac:apt28", l: "APT28", m: "APT28" } };
  const out = AF.resolve(set, { x: "APT28 hackers attacked Linux servers, ransomware Inc silence", g: "Security news" }, {}), ks = Object.keys(out);
  ok("resolve drops blocked names, keeps real ones", ks.indexOf("rg:inc") < 0 && ks.indexOf("ac:silence") < 0 && ks.indexOf("vd:linux") < 0 && ks.some(k => /apt28/.test(k)), ks);
  const out2 = AF.resolve({ "rg:inc": { k: "rg:inc", l: "INC", m: "INC Ransom" } }, { x: "victim posted by INC ransomware", g: "Ransomware claims" }, {}); ok("rg:inc blocked even in the claims feed (value 0)", Object.keys(out2).indexOf("rg:inc") < 0, Object.keys(out2));
  /* pruneBlocked removes block-listed nodes and their links, keeps the search node */
  const GP = { nodes: [{ k: "mw:net", t: "mw", l: "Net" }, { k: "ac:apt28", t: "ac", l: "APT28" }, { k: "vd:linux", t: "vd", l: "Linux" }], emap: {}, qk: "vd:linux" }; X.sedge(GP, "ac:apt28", "mw:net", "tool", "x", "s"); X.sedge(GP, "ac:apt28", "vd:linux", "vendor", "x", "s"); X.pruneBlocked(GP);
  ok("pruneBlocked drops node and its edge", GP.nodes.every(n => n.k !== "mw:net") && Object.keys(GP.emap).length === 1 && GP.nodes.some(n => n.k === "vd:linux"), GP.nodes.map(n => n.k));
  /* iocLinks: co-occurring actor and family */
  const turla = I.actors.turla; ok("fixture entity has families", turla && turla.x.length > 2);
  const mk = (k, t, l) => ({ k, t, l, n: 1, rec: [], hop: 1 });
  let G = { nodes: [mk("ac:turla", "ac", "Turla"), mk("mw:" + turla.x[0].toLowerCase(), "mw", turla.x[0]), mk("ac:silence", "ac", "Silence"), mk("q:turla", "q", "turla")], emap: {}, edges: [], qk: "q:turla" };
  X.iocLinks(G, D);
  const ed = Object.keys(G.emap).map(k => G.emap[k]); const share = ed.filter(e => e.ty === "shares indicators");
  ok("shares-indicators edge added", share.length === 1 && /Turla/.test(share[0].lab), ed);
  ok("actor node marked with tagged count", G.nodes[0].ioc && G.nodes[0].ioc.n === turla.n, G.nodes[0].ioc);
  ok("block-listed actor not marked", !G.nodes[2].ioc);
  ok("existing documented edge is not overwritten", (() => { const G2 = { nodes: [mk("ac:turla", "ac", "Turla"), mk("mw:" + turla.x[0].toLowerCase(), "mw", turla.x[0])], emap: {}, qk: "q:x" }; X.sedge(G2, "ac:turla", "mw:" + turla.x[0].toLowerCase(), "tool", "documented", "src"); X.iocLinks(G2, D); const e = Object.values(G2.emap)[0]; return e.ty === "tool" && Object.keys(G2.emap).length === 1; })());
  /* indicator search adds tagged nodes, max 4 each */
  const row = { t: "ipv4", a: "Turla;APT28;Lazarus Group;Sandworm Team;MuddyWater", f: "Kazuar;Gazer;LunarWeb;TinyTurla;Mimikatz;LockBit", v: "CVE-2024-3400;CVE-2023-1111;cve-2022-2222;CVE-2021-3333;CVE-2020-4444", so: "unit42" };
  const D2 = Object.assign({}, D, { ioctRow: row }); G = { nodes: [mk("ip:203.0.113.9", "ip", "203.0.113.9")], emap: {}, edges: [], qk: "ip:203.0.113.9" }; X.iocLinks(G, D2);
  const cnt = t => G.nodes.filter(n => n.t === t).length; ok("max 4 actors, 4 families, 4 CVEs", cnt("ac") === 4 && cnt("mw") === 4 && cnt("cve") === 4, G.nodes.map(n => n.k));
  const tg = Object.values(G.emap).filter(e => e.ty === "tagged as"); ok("tagged-as edges from the query node", tg.length === 12 && tg.every(e => e.from === "ip:203.0.113.9" || e.a === "ip:203.0.113.9" || e.b === "ip:203.0.113.9"), tg.length);
  ok("tagged nodes carry the ioc count when indexed", G.nodes.some(n => n.t === "ac" && n.ioc && n.ioc.n > 0));
  ok("no tagged nodes without an indicator row", (() => { const G3 = { nodes: [mk("ip:1.2.3.4", "ip", "1.2.3.4")], emap: {}, qk: "ip:1.2.3.4" }; X.iocLinks(G3, D); return G3.nodes.length === 1; })());
  ok("iocLinks is a no-op without the index", (() => { const G4 = { nodes: [mk("ac:turla", "ac", "Turla")], emap: {}, qk: "x" }; X.iocLinks(G4, {}); return !G4.nodes[0].ioc; })());
  ok("block-listed tag values are not added as nodes", (() => { const G5 = { nodes: [mk("ip:203.0.113.9", "ip", "x")], emap: {}, qk: "ip:203.0.113.9" }; X.iocLinks(G5, Object.assign({}, D, { ioctRow: { t: "ipv4", a: "Silence", f: "Net;Tor" } })); return G5.nodes.length === 1; })());
  /* cards */
  const cl = { kind: "ip", v: "203.0.113.9" }, html = X.ioTagCard(cl, Object.assign({}, D, { ioctRow: Object.assign({}, row, { nt: "<img src=x onerror=1>", fp: "<b>shared host</b>", rf: "https://example.org/r" }) }));
  ok("tag card content and escaping", /Tagged in ARGOS-Data/.test(html) && /href="#q=Turla"/.test(html) && !/<img/.test(html) && /&lt;img/.test(html) && !/<b>shared/.test(html) && /Possible false positive/.test(html), html.slice(0, 200));
  ok("tag card empty without row", X.ioTagCard(cl, D) === "");
  w.AF.cur = null; const nc = X.ioNameCard(X.ioName(D, ["turla"])); ok("name card", /Turla/.test(nc) && /tagged \(/.test(nc) && /attack\.mitre\.org\/groups\/G0010/.test(nc), nc.slice(0, 120));
  ok("name card empty for null", X.ioNameCard(null) === "");
  ok("datalab.html cache-bust bumped", /datalab_search\.js\?v=lab6/.test(fs.readFileSync(path.join(R, "datalab.html"), "utf8")));
  /* STIX export */
  const GS = { nodes: [mk("ac:apt28", "ac", "APT28"), mk("mw:x", "mw", "X-Agent"), mk("cve:c", "cve", "CVE-2024-3400"), mk("tq:t", "tq", "T1059.001 PowerShell"), mk("ip:1.2.3.4", "ip", "1.2.3.4")], emap: {}, qk: "ac:apt28", edges: [] };
  GS.edges = [{ a: "mw:x", b: "ac:apt28", s: 1, lab: "uses", src: "https://attack.mitre.org", cf: 0.9, w: 2 }, { a: "ac:apt28", b: "tq:t", cf: 0.5, w: 3 }, { a: "ac:apt28", b: "ip:1.2.3.4", cf: 0.5, w: 1 }];
  const sb = X.stixBundle(GS, "apt28", "2026-12-18T00:00:00.000Z"), js = JSON.stringify(sb);
  ok("stix bundle shape", sb.type === "bundle" && /^bundle--[0-9a-f-]{36}$/.test(sb.id) && sb.objects.every(o => /^[a-z-]+--[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(o.id) && o.spec_version === "2.1"), sb.id);
  ok("stix has actor, malware, vuln, technique", ["intrusion-set", "malware", "vulnerability", "attack-pattern"].every(t => sb.objects.some(o => o.type === t)));
  ok("stix never exports IPs", !/1\.2\.3\.4/.test(js) && !sb.objects.some(o => o.type === "indicator" || o.type === "ipv4-addr"));
  const rels = sb.objects.filter(o => o.type === "relationship"); ok("stix relationships point intrusion-set uses malware/technique, no dangling refs", rels.length === 2 && rels.every(r => r.relationship_type === "uses" && /^intrusion-set--/.test(r.source_ref) && sb.objects.some(o => o.id === r.target_ref)), rels.map(r => r.source_ref.slice(0, 14)));
  ok("stix deterministic", JSON.stringify(X.stixBundle(GS, "apt28", "2026-12-18T00:00:00.000Z")) === js);
  ok("stix technique has ATT&CK ref", sb.objects.some(o => o.type === "attack-pattern" && o.external_references && /attack\.mitre\.org\/techniques\/T1059\/001/.test(o.external_references[0].url)));
  /* CVE enrichment */
  const kv = JSON.parse(fs.readFileSync(path.join(R, "kev.json"), "utf8")).vulnerabilities[0].cveID, ep = Object.keys(JSON.parse(fs.readFileSync(path.join(R, "epss.json"), "utf8")).scores)[0];
  const c1 = await X.cveInfo(kv), c2 = await X.cveInfo("CVE-1999-0001"), c3 = await X.cveInfo("<img src=x>"), c4 = await X.cveInfo(ep);
  ok("cve info: KEV hit", /Known Exploited/.test(c1) && /nvd\.nist\.gov\/vuln\/detail\/CVE-/.test(c1), c1.slice(0, 160));
  ok("cve info: not on KEV and no EPSS says so", /Not on the CISA/.test(c2) && /No EPSS score/.test(c2));
  ok("cve info: rejects non-CVE input", c3 === "");
  ok("cve info: EPSS shown when local file has it", /EPSS \(chance/.test(c4) && /%/.test(c4), c4.slice(0, 200));
  ok("no page errors", errs.filter(e => !/404/.test(e)).length === 0, errs.slice(0, 3));
  console.log(n + " checks, " + fails + " failure(s)"); console.log(fails ? "FAIL" : "PASS"); w.close(); srv.close(); process.exit(fails ? 1 : 0);
})().catch(e => { console.log("CRASH", e); process.exit(1); });
