/* Structure tests for argos_export.js against the real repo data. Run: node tests/export.test.js  (no dependencies) */
const fs = require("fs"), path = require("path"), R = path.join(__dirname, "..");
const X = require(path.join(R, "argos_export.js"));
const J = n => JSON.parse(fs.readFileSync(path.join(R, n), "utf8"));
const D = { links: J("actor_links.json"), origin: J("actor_origin.json"), reporting: J("actor_reporting.json"), corr: J("correlations.json") };
let n = 0, fails = 0; const ok = (name, c, x) => { n++; if (!c) { fails++; console.log("FAIL", name, x === undefined ? "" : String(JSON.stringify(x)).slice(0, 300)); } };
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const l0 = D.corr.links[0], ids = [l0.a, l0.b, "G0001"];

// STIX 2.1
const b = X.toSTIX(D, ids); ok("bundle type", b.type === "bundle" && /^bundle--/.test(b.id) && UUID.test(b.id.slice(8)));
const byId = {}; b.objects.forEach(o => { ok("unique id " + o.id, !byId[o.id]); byId[o.id] = o; });
const REQ = ["type", "id", "created", "modified"];
b.objects.forEach(o => {
  ok("sdo required " + o.type, REQ.every(k => o[k]), o); ok("uuid " + o.id, UUID.test(o.id.split("--")[1]) && o.id.split("--")[0] === o.type, o.id);
  ok("spec_version", o.spec_version === "2.1", o.type);
  if (o.type === "relationship") { ok("rel refs resolve", byId[o.source_ref] && byId[o.target_ref], o); ok("rel type", /^[a-z][a-z0-9-]*$/.test(o.relationship_type)); }
  if (o.type === "report") { ok("report has refs", o.object_refs.length && o.published && o.external_references[0].url); }
  if (o.type === "intrusion-set") ok("intrusion-set name", !!o.name);
});
ok("intrusion sets = 3", b.objects.filter(o => o.type === "intrusion-set").length === 3);
ok("attack-patterns have mitre ref", b.objects.filter(o => o.type === "attack-pattern").every(o => o.external_references[0].source_name === "mitre-attack" && /^T\d{4}/.test(o.external_references[0].external_id)));
const inf = b.objects.filter(o => o.type === "relationship" && o.relationship_type === "related-to");
ok("correlation exported as inferred, low confidence", inf.length >= 1 && inf.every(o => /INFERRED, NOT PROOF/.test(o.description) && o.confidence <= 20 && o.x_argos_kind === "inferred"));
ok("custom props are x_ prefixed", b.objects.every(o => Object.keys(o).every(k => /^[a-z0-9_]+$/.test(k) && !/^argos/.test(k))));
ok("deterministic", JSON.stringify(X.toSTIX(D, ids)) === JSON.stringify(b));
ok("no undefined values", !JSON.stringify(b).includes("undefined"));
ok("JSON round trip", JSON.stringify(JSON.parse(JSON.stringify(b))) === JSON.stringify(b));
ok("unknown id ignored", X.toSTIX(D, ["NOPE"]).objects.length === 1);

// MISP
const m = X.toMISP(D, ids, "2026-12-18").Event;
ok("misp event fields", UUID.test(m.uuid) && m.info && m.date === "2026-12-18" && ["1", "2", "3", "4"].includes(m.threat_level_id) && Array.isArray(m.Attribute) && Array.isArray(m.Tag));
ok("misp attributes", m.Attribute.every(a => a.type && a.category && a.value && a.to_ids === false));
ok("misp galaxy tags", m.Tag.some(t => /^misp-galaxy:mitre-intrusion-set=".+ - G\d{4}"$/.test(t.name)) && m.Tag.some(t => /^misp-galaxy:mitre-attack-pattern=".+ - T\d{4}/.test(t.name)));
ok("misp no articles without url", m.Attribute.every(a => a.type !== "link" || /^https?:\/\//.test(a.value)));

// Navigator
const nv = X.toNavigator(D, ids);
ok("navigator layer", nv.domain === "enterprise-attack" && nv.versions.layer === "4.5" && nv.versions.navigator && nv.versions.attack && nv.techniques.length > 10);
ok("navigator techniques", nv.techniques.every(t => /^T\d{4}(\.\d{3})?$/.test(t.techniqueID) && t.score >= 1 && t.score <= 3));
ok("navigator gradient", nv.gradient.colors.length === 2 && nv.gradient.maxValue >= 1 && nv.gradient.maxValue === Math.max(...nv.techniques.map(t => t.score)));
ok("navigator shared technique scores 2+", nv.techniques.some(t => t.score >= 2));

// CSV
const csv = X.toCSV(D, ids); const lines = csv.trim().split("\r\n");
ok("csv header", lines[0] === "actor_id,actor,aliases,reported_origin,reported_sponsor,kind,item_id,item_name,detail,source_url,link_kind");
function parse(t) { const rows = []; let r = [], c = "", q = false; for (let i = 0; i < t.length; i++) { const ch = t[i]; if (q) { if (ch === '"') { if (t[i + 1] === '"') { c += '"'; i++; } else q = false; } else c += ch; } else if (ch === '"') q = true; else if (ch === ",") { r.push(c); c = ""; } else if (ch === "\r") { } else if (ch === "\n") { r.push(c); rows.push(r); r = []; c = ""; } else c += ch; } return rows; }
const rows = parse(csv); ok("csv rectangular", rows.every(r => r.length === 11), rows.find(r => r.length !== 11));
ok("csv has technique and correlation rows", rows.some(r => r[5] === "technique") && rows.some(r => r[5] === "correlation" && r[10] === "inferred, not proof"));
const evil = X.toCSV({ links: { groups: [{ id: "X", n: "=HYPERLINK(\"http://x\")", a: [], t: [], s: [], u: "u" }] } }, ["X"]);
ok("csv formula guard on header-free data (no rows when empty)", evil.trim().split("\r\n").length === 1);
const evil2 = X.toCSV({ links: { groups: [{ id: "X", n: "=cmd|' /C calc'!A0", a: [], t: ["T1003"], s: [], u: "u" }], tech: {} } }, ["X"]);
ok("csv formula guard", /,'=cmd/.test(evil2) && !/\r\n=cmd/.test(evil2) && parse(evil2)[1][1].startsWith("'="), evil2);

console.log(fails ? fails + " of " + n + " checks FAILED" : "export tests: " + n + " checks passed"); process.exit(fails ? 1 : 0);
