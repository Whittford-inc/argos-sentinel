/* Tests for argos_case.js. Run: node tests/case.test.js (no dependencies) */
const fs = require("fs"), path = require("path"), R = path.join(__dirname, "..");
const C = require(path.join(R, "argos_case.js"));
const J = n => JSON.parse(fs.readFileSync(path.join(R, n), "utf8"));
const D = { links: J("actor_links.json") }, corr = J("correlations.json");
let n = 0, fails = 0; const ok = (name, c, x) => { n++; if (!c) { fails++; console.log("FAIL", name, x === undefined ? "" : String(JSON.stringify(x)).slice(0, 300)); } };

const c = C.newCase("Test");
ok("add actor", C.addItem(c, { type: "actor", id: "G0007", name: "APT28" }).ok);
ok("dedupe case-insensitive", !C.addItem(c, { type: "actor", id: "g0007", name: "APT28" }).ok);
ok("unknown type refused", !C.addItem(c, { type: "bogus", id: "x" }).ok);
C.addItem(c, { type: "cve", id: "CVE-2024-3400", name: "CVE-2024-3400" });
ok("lead link ok", C.addLink(c, { type: "actor", id: "G0007" }, { type: "cve", id: "CVE-2024-3400" }, "lead", "co-mentioned").ok);
ok("documented without URL refused", !C.addLink(c, { type: "actor", id: "G0007" }, { type: "cve", id: "CVE-2024-3400" }, "documented", "x").ok);
ok("documented with javascript: URL refused", !C.addLink(c, { type: "actor", id: "G0007" }, { type: "cve", id: "CVE-2024-3400" }, "documented", "x", "javascript:alert(1)").ok);
ok("documented with https URL ok", C.addLink(c, { type: "actor", id: "G0007" }, { type: "cve", id: "CVE-2024-3400" }, "documented", "advisory", "https://www.cisa.gov/example").ok);
ok("self link refused", !C.addLink(c, { type: "cve", id: "CVE-2024-3400" }, { type: "cve", id: "CVE-2024-3400" }, "lead", "").ok);
ok("link to missing item refused", !C.addLink(c, { type: "actor", id: "G0007" }, { type: "actor", id: "G9999" }, "lead", "").ok);
ok("note", C.addNote(c, "Check <b>patch</b> status").ok && !C.addNote(c, "  ").ok);

// URL round trip, including non-ASCII
C.addItem(c, { type: "indicator", id: "203.0.113.9", name: "203.0.113.9" }); C.addNote(c, "Überprüfen: 東京");
const enc = C.encode(c), d = C.decode(enc);
ok("encode is url-safe", /^[A-Za-z0-9_-]+$/.test(enc));
ok("round trip", d.ok && JSON.stringify(d.case) === JSON.stringify(c), d.why);
ok("fits", C.fits(c));

// hostile input
ok("garbage fragment", !C.decode("!!!notbase64").ok);
ok("oversize fragment", !C.decode("A".repeat(20000)).ok);
ok("array rejected", !C.sanitize([]).ok && !C.sanitize(null).ok && !C.sanitize("x").ok);
ok("wrong version rejected", !C.sanitize({ v: 2 }).ok);
const evil = C.sanitize({ v: 1, title: "t", items: [{ type: "actor", id: "A", name: "A", u: "javascript:alert(1)" }, { type: "actor", id: "B" }, 5, null],
  links: [{ a: "actor:a", b: "actor:b", kind: "documented", why: "x" }, { a: "actor:a", b: "actor:b", kind: "lead", why: "ok" }, { a: 1 }] });
ok("evil sanitized", evil.ok && evil.case.items.length === 2 && !evil.case.items[0].u && evil.case.links.length === 1 && evil.case.links[0].kind === "lead" && evil.dropped === 4, evil);
const big = C.newCase("big"); for (let i = 0; i < 100; i++) C.addItem(big, { type: "cve", id: "CVE-2020-" + (1000 + i) });
ok("item cap", big.items.length === C.MAX.items);
ok("long text clipped", C.addNote(C.newCase("x"), "a".repeat(5000)).item.text.length === C.MAX.text);
ok("proto pollution safe", (C.sanitize(JSON.parse('{"v":1,"__proto__":{"x":1},"items":[],"links":[]}')).ok) && ({}).x === undefined);

// export / import
const imp = C.importJSON(C.exportJSON(c)); ok("export/import", imp.ok && JSON.stringify(imp.case) === JSON.stringify(c));
ok("bad import", !C.importJSON("{nope").ok);

// remove cascades
const c2 = C.decode(enc).case; C.removeItem(c2, "cve", "CVE-2024-3400"); ok("remove cascades links", c2.links.length === 0 && c2.items.length === c.items.length - 1);

// resolve against real data
const r = x => C.resolve(x, D);
ok("resolve alias", r("Fancy Bear").some(o => o.type === "actor" && o.id === "G0007") || r("APT28").some(o => o.id === "G0007"), r("APT28"));
ok("resolve G id", r("G0007")[0].name === "APT28", r("G0007"));
ok("resolve T id with name", r("T1053.005")[0].name === "Scheduled Task", r("T1053.005"));
ok("resolve sub technique url", /T1566\/001/.test(r("T1566.001")[0].u));
ok("resolve CVE", r("cve-2024-3400")[0].id === "CVE-2024-3400");
ok("resolve ip", r("203.0.113.9")[0].type === "indicator");
ok("resolve tool", r("Mimikatz").some(o => o.type === "tool"));
ok("technique by name", r("scheduled task").some(o => o.id === "T1053.005"));
ok("short query no fuzzy flood", r("ap").length === 0);
ok("empty", r("").length === 0);

// suggestions are always leads, inferred
const l0 = corr.links[0], c3 = C.newCase("s"); C.addItem(c3, { type: "actor", id: l0.a, name: l0.an }); C.addItem(c3, { type: "actor", id: l0.b, name: l0.bn });
const sg = C.suggest(c3, corr); ok("suggestion found", sg.length >= 1 && /^Inferred, not proof/.test(sg[0].why), sg[0]);
C.addLink(c3, sg[0].a, sg[0].b, "lead", sg[0].why); ok("suggestion not repeated", C.suggest(c3, corr).length === 0);
ok("briefing labels lead as inferred", /LEAD, inferred, not proof/.test(C.briefing(c3)));

console.log(n + " checks, " + fails + " failed"); process.exit(fails ? 1 : 0);
