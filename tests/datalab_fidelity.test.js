/* Checks for datalab_fidelity.js. No dependencies. Run from the repo root:  node tests/datalab_fidelity.test.js   (exits 1 on a failure)
   Covers: whole-word search, IP and one-word-name checks, merged identities, the association test, wording-based link types,
   weekly counts, and the lead-and-lag band (by simulation: how often two unrelated series are flagged, and whether a real lead is found). */
const path = require("path"), fs = require("fs"), R = path.join(__dirname, "..");
const AF = require(path.join(R, "datalab_fidelity.js"));
let fails = 0, n = 0;
function ok(name, cond, extra) { n++; if (!cond) { fails++; console.log("FAIL", name, extra === undefined ? "" : JSON.stringify(extra)); } }
const jl = f => JSON.parse(fs.readFileSync(path.join(R, f), "utf8"));
const D = { al: jl("actor_links.json"), feeds: jl("threat_feeds.json"), kev: jl("kev.json") };
const reg = AF.registry(D);

// 1. whole-word search
const W = (q, x, raw) => AF.matcher([q.toLowerCase()], raw ? [q] : null).count(x.toLowerCase(), x) === 1;
ok("uk not in Ukraine", !W("uk", "Talks in Ukraine about bulk grain"));
ok("uk as a word", W("uk", "The UK said"));
ok("apt not in adaptive", !W("apt", "adaptive capture chapter"));
ok("apt finds APT28", W("apt", "APT28 and others"));
ok("lockbit finds lockbit5", W("lockbit", "new lockbit5 listing"));
ok("plural and possessive", W("hacker", "the hackers' tools") && W("iran", "Iran's navy"));
ok("ICE in capitals only", W("ICE", "ICE agents said", true) && !W("ICE", "police service on ice", true));
ok("partial CVE id is a prefix", W("cve-2026-14", "see CVE-2026-142748"));
ok("complete IP is exact", !AF.tokRe("193.47.62.14").test("at 193.47.62.149 now") && AF.tokRe("193.47.62.149").test("at 193.47.62.149."));
ok("demonym through alternates", AF.matcher(["iran"], null, t => ["iran", "iranian", "iranians"]).count("iranian drones") === 1);

// 2. entity checks
ok("version is not an IP", !AF.validIp("10.0.0.50", "firmware through 10.0.0.50 allows", 17) && !AF.validIp("2.26.17.4", "versions before 2.26.17.4", 16));
ok("real IP", AF.validIp("193.47.62.149", "seen from 193.47.62.149 today", 10) && !AF.validIp("300.1.1.1"));
const res = (set, rec) => Object.keys(AF.resolve(set, rec, D));
ok("everyday word without cyber wording is dropped", res({ "rg:everest": { k: "rg:everest", l: "everest", m: "Everest" } }, { g: "Country news", x: "Climbers reach Everest base camp" }).length === 0);
ok("same word with ransomware wording is kept", res({ "rg:everest": { k: "rg:everest", l: "everest", m: "Everest" } }, { g: "Country news", x: "Everest ransomware gang lists a new victim" }).length === 1);
ok("one-word actor alias needs context", res({ "ac:turla": { k: "ac:turla", l: "Turla", m: "Snake" } }, { g: "Country news", x: "A Snake was found in the garden" }).length === 0);

// 3. one identity per entity
ok("LockBit versions merge", AF.key("mw", "LockBit 3.0") === AF.key("mw", "LockBit 2.0") && AF.key("rg", "lockbit5") === AF.key("mw", "LockBit 3.0"));
ok("spacing variants merge", AF.canon("Agent Tesla") === AF.canon("AgentTesla") && AF.canon("Lumma Stealer") === AF.canon("LummaStealer"));
ok("leak-site brand, ATT&CK group and family are one", AF.key("rg", "thegentlemen") === AF.key("ac", "The Gentlemen") && AF.key("mw", "The Gentlemen Ransomware") === AF.key("rg", "thegentlemen"));
ok("namesakes stay apart", AF.key("mw", "MEDUSA") !== AF.key("mw", "Medusa Ransomware") && AF.canon("medusalocker") !== AF.canon("medusa") && AF.canon("Cobalt Strike") !== AF.canon("Cobalt Group"));
ok("ids keep their numbers", AF.canon("APT28") === "apt28" && AF.canon("Storm-0558") === "storm0558" && AF.canon("FIN7") === "fin7");
const names = D.al.groups.map(g => g.n), cs = new Set(names.map(x => AF.canon(x)));
ok("no two ATT&CK groups collapse", cs.size === names.length, [names.length, cs.size]);

// 4. association test
const a = AF.g2(5, 10, 12, 1000), b = AF.g2(2, 400, 300, 1000);
ok("more than chance", a.lift > 40 && a.p < 1e-6 && a.g2 > 0, a);
ok("less than chance is never significant", b.lift < 1 && b.p === 1 && b.g2 < 0, b);
const fam = [0.0004, 0.001, 0.03, 0.04, 0.049, 0.2, 0.5, 1].map(p => ({ p })); AF.bh(fam);
ok("BH keeps order and is no smaller than p", fam.every((x, i) => x.q >= x.p - 1e-12 && (i === 0 || x.q >= fam[i - 1].q - 1e-12)), fam.map(x => x.q));
ok("tested needs 5 items, q<0.05 and lift>1", AF.tested({ q: 0.01, lift: 3, cg: 5 }) && !AF.tested({ q: 0.01, lift: 3, cg: 4 }) && !AF.tested({ q: 0.2, lift: 3, cg: 9 }) && !AF.tested({ q: 0.01, lift: 0.8, cg: 9 }));
ok("untested link is never High", AF.band(AF.conf({ w: 40, pubs: 9, age: 1, q: null })) !== "High" && AF.band(AF.conf({ w: 12, pubs: 5, age: 2, q: 0.001, lift: 9, cg: 12 })) === "High");
ok("one publisher is capped", AF.conf({ w: 30, pubs: 1, age: 1, q: 0.001, lift: 9, cg: 30 }) <= 0.6);

// 5. de-duplication and publishers
ok("Cyrillic place names stay apart", AF.dupKey("Drone Threat · Оболонь") !== AF.dupKey("Drone Threat · Київ"));
ok("case and punctuation do not", AF.dupKey("Exchange zero-day: exploited!") === AF.dupKey("exchange ZERO DAY exploited"));
ok("publisher is the registrable domain", AF.pub({ u: "https://www.bbc.co.uk/news/x" }) === "bbc.co.uk" && AF.pub({ u: "https://news.example.com/a" }) === "example.com" && AF.pubCount([{ u: "https://a.example.com/1" }, { u: "https://b.example.com/2" }]) === 1);

// 6. link types from the wording
const A = x => ({ t: "ac", names: x }), C = x => ({ t: "co", names: x }), V = x => ({ t: "vd", names: x }), X = x => ({ t: "cve", names: x }), M = x => ({ t: "mw", names: x }), L = x => ({ t: "lm", names: x });
const rel = (t, p, q) => { const r = AF.relOf(t, p, q); return r ? r.ty + (r.from ? " " + r.from : "") + (r.pol !== "stated" ? " " + r.pol : "") : null; };
[["Researchers say APT28 exploited CVE-2026-1111 in March.", A(["APT28"]), X(["CVE-2026-1111"]), "exploits a"],
 ["CVE-2026-1111 was exploited by Fancy Bear, vendor says.", A(["APT28", "Fancy Bear"]), X(["CVE-2026-1111"]), "exploits a"],
 ["Russia denied it attacked Ukraine on Tuesday.", C(["Russia"]), C(["Ukraine"]), "targets a denied"],
 ["Ukraine was reportedly struck by Russian drones.", C(["Russia", "Russian"]), C(["Ukraine"]), "targets a alleged"],
 ["Ukraine hit by Russian missiles overnight", C(["Russia", "Russian"]), C(["Ukraine"]), "targets a"],
 ["Russia and Ukraine held talks. Later, a strike.", C(["Russia"]), C(["Ukraine"]), "talks with"],
 ["Japanese cybersecurity giant Trend Micro breached through Microsoft vulnerability", C(["Japan", "Japanese"]), V(["Microsoft"]), null],
 ["Microsoft IIS NemesIIS attack\nCyber · Japan · Trend Micro says one server leaked", C(["Japan"]), L(["Trend Micro"]), null],
 ["Acronis backup flaw exploited\nUnited Kingdom · Cyber · channelbuzz.ca", C(["United Kingdom"]), V(["Acronis"]), null],
 ["Qatar strongly condemns Iran's targeting of Qatari gas carrier", C(["Qatar", "Qatari"]), C(["Iran", "Iranian"]), "accuses a"],
 ["Lazarus Group deploys new MagicRAT malware against energy firms", A(["Lazarus Group"]), M(["MagicRAT"]), "uses a"],
 ["SUNBURST backdoor attributed to APT29 by US officials", M(["SUNBURST"]), A(["APT29"]), "attributed to a"],
 ["Microsoft patches CVE-2026-2222 in Exchange", V(["Microsoft"]), X(["CVE-2026-2222"]), "patches a"],
 ["US sanctions Iranian hackers over water utility attacks", C(["US"]), C(["Iran", "Iranian"]), "sanctions a"]
].forEach(t => ok("wording: " + t[0].slice(0, 50), rel(t[0], t[1], t[2]) === t[3], [rel(t[0], t[1], t[2]), t[3]]));
const tal = AF.relTally([{ t: "1", x: "Iran struck Israel overnight" }, { t: "2", x: "Israel strikes Iran in reply" }, { t: "3", x: "Iran hit Israel again" }, { t: "4", x: "Israel bombed Iran" }], C(["Iran"]), C(["Israel"]));
ok("strikes both ways claim no direction", tal && tal.ty === "targets" && tal.both === 1 && tal.from === "", tal);

// 8. weekly counts
ok("week starts on Monday", AF.weekOf("2026-12-16") === "2026-12-14" && AF.weekOf("2026-12-13") === "2026-12-07");
ok("copies count once per week", JSON.stringify(AF.weekly([{ t: "A", d: "2026-12-15" }, { t: "a!", d: "2026-12-16" }, { t: "B", d: "2026-12-08" }])) === JSON.stringify({ "2026-12-14": 1, "2026-12-07": 1 }));

// 9. lead and lag: simulate daily counts with a weekend dip
let seed = 20261216 >>> 0; function rnd() { seed = (seed + 0x6D2B79F5) >>> 0; let t = seed; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; }
function gauss() { let u = 0; while (!u) u = rnd(); return Math.sqrt(-2 * Math.log(u)) * Math.cos(6.2832 * rnd()); }
function pois(l) { if (l > 40) return Math.max(0, Math.round(l + Math.sqrt(l) * gauss())); let Lm = Math.exp(-l), k = 0, p = 1; do { k++; p *= rnd(); } while (p > Lm); return k - 1; }
function mk(n) { let x = 0, o = []; const Wk = [1, 1.05, 1.1, 1.05, .95, .45, .4]; for (let i = 0; i < n; i++) { x = .8 * x + .25 * gauss(); o.push(pois(30 * Math.exp(x) * Wk[i % 7])); } return o; }
function oldAny(p, q) { const d = v => v.slice(1).map((x, i) => x - v[i]), da = d(p), db = d(q), band = 1.96 / Math.sqrt(da.length); let best = 0; for (let Lg = -7; Lg <= 7; Lg++) { const r = AF.corrAt(da, db, Lg); if (r != null && Math.abs(r) > Math.abs(best)) best = r; } return Math.abs(best) > band; }
const T = 600; let oldFp = 0, newFp = 0, found = 0, gridFp = 0;
for (let t = 0; t < T; t++) { const p = mk(90), q = mk(90); if (oldAny(p, q)) oldFp++; if (AF.lagScan(p, q, 0).sig) newFp++; if (AF.pairGrid([p, q], 0).cells[0].sig) gridFp++;
  const q2 = mk(90).map((x, i) => i >= 3 ? Math.max(0, Math.round(.35 * x + .65 * p[i - 3])) : x), S = AF.lagScan(p, q2, 0); if (S.sig && S.best.L === 3) found++; }
console.log("lead and lag, 90 days, weekend dip, " + T + " trials: unrelated series flagged " + (100 * oldFp / T).toFixed(0) + "% before, " + (100 * newFp / T).toFixed(1) + "% now; same-day " + (100 * gridFp / T).toFixed(1) + "%; a real 3-day lead found " + (100 * found / T).toFixed(0) + "%");
ok("old rule flagged almost everything", oldFp / T > 0.9, oldFp / T);
ok("unrelated series flagged about 1 in 20", newFp / T < 0.09, newFp / T);
ok("same-day grid about 1 in 20", gridFp / T < 0.09, gridFp / T);
ok("a real lead is found at the right lag", found / T > 0.9, found / T);
ok("band for 15 bars", Math.abs(AF.zMax(15) - 2.935) < 0.01 && Math.abs(AF.zMax(1) - 1.96) < 0.01);

console.log(n + " checks, " + fails + " failed");
process.exit(fails ? 1 : 0);
