/* Tests for analyze_packs.js (safe rule-pack import) and tools/pack_hash.py. Run from the site folder: node tests/analyze_packs.test.js */
const path = require("path"), fs = require("fs"), os = require("os"), cp = require("child_process"), crypto = require("crypto"), R = path.join(__dirname, "..");
const P = require(path.join(R, "analyze_packs.js")), Y = require(path.join(R, "analyze_yara.js"));
let n = 0, fails = 0; function ok(name, cond, extra) { n++; if (!cond) { fails++; console.log("FAIL", name, extra === undefined ? "" : (typeof extra === "string" ? extra : JSON.stringify(extra)).slice(0, 300)); } }
const sha = s => crypto.createHash("sha256").update(s, "utf8").digest("hex");
const GOOD = 'rule Demo_One { meta: author = "A. Person" severity = "high" strings: $a = "needle" nocase condition: $a }\nrule Demo_Two { strings: $x = { 4D 5A ?? 00 } condition: $x at 0 }\n';
(async () => {
  /* hash helpers */
  ok("sha256 matches node", (await P.sha256Hex(GOOD)) === sha(GOOD));
  ok("sha256 of non-ascii text uses utf-8", (await P.sha256Hex("héllo ✓")) === sha("héllo ✓"));
  const h = sha(GOOD);
  ok("normHash bare", P.normHash(h) === h);
  ok("normHash upper case", P.normHash(h.toUpperCase()) === h);
  ok("normHash sha256sum line", P.normHash(h + "  pack.yar\n") === h);
  ok("normHash prefixed", P.normHash("sha256:" + h) === h);
  ok("normHash rejects short or long", P.normHash(h.slice(1)) === "" && P.normHash(h + "a") === "");
  ok("normHash rejects other junk", P.normHash("not a hash") === "" && P.normHash("") === "");

  /* urls */
  ok("https accepted", P.checkUrl("https://example.org/a/pack.yar").ok);
  ok("http refused", !P.checkUrl("http://example.org/p.yar").ok);
  ok("ftp, file, data, javascript refused", ["ftp://x/p", "file:///etc/passwd", "data:text/plain,hi", "javascript:alert(1)", "blob:https://x/1"].every(u => !P.checkUrl(u).ok));
  ok("credentials in address refused", !P.checkUrl("https://user:pw@example.org/p.yar").ok);
  ok("empty and nonsense refused", !P.checkUrl("").ok && !P.checkUrl("https://").ok);
  ok("relative path resolves against an https page", P.checkUrl("analyze_packs/argos_sample.yar", "https://site.test/analyze.html").url === "https://site.test/analyze_packs/argos_sample.yar");
  ok("relative path on an http page is refused", !P.checkUrl("p.yar", "http://site.test/a.html").ok);

  /* vetting */
  let v = P.vet(GOOD);
  ok("good pack vets clean", v.errors.length === 0 && v.warnings.length === 0 && v.rules === 2 && v.names[0] === "Demo_One", v);
  ok("author hint read from meta", /A\. Person/.test(v.meta.hint || ""), v.meta);
  ok("empty refused", P.vet("  \n").errors.length === 1);
  ok("web page refused", P.vet("<!DOCTYPE html><html><body>nope</body></html>").errors[0].indexOf("web page") > -1);
  ok("text with no rules refused", /No rules found/.test(P.vet("hello world").errors[0]));
  ok("oversized refused", P.vet("rule A { condition: true }\n" + " ".repeat(1600000)).errors.some(e => /MB/.test(e)));
  const many = Array.from({ length: 501 }, (_, i) => "rule R" + i + " { condition: true }").join("\n");
  ok("too many rules refused", P.vet(many).errors.some(e => /More than 500 rules/.test(e)));
  ok("500 rules allowed", P.vet(many.split("\n").slice(0, 500).join("\n")).errors.length === 0);
  ok("module import warns", P.vet('import "pe"\nrule A { condition: pe.is_dll() }').warnings.some(w => /import/.test(w)));
  ok("include warns", P.vet('include "other.yar"\nrule A { condition: true }').warnings.some(w => /include/.test(w)));
  ok("very long regex refused", P.vet("rule A { strings: $r = /" + "a".repeat(450) + "/ condition: $r }").errors.some(e => /longer than 400/.test(e)));
  ok("nested repeat regex warns", P.vet("rule A { strings: $r = /(a+)+b/ condition: $r }").warnings.some(w => /slow/.test(w)));
  ok("several .* in a row warns", P.vet("rule A { strings: $r = /a.*b.*c.*d/ condition: $r }").warnings.some(w => /slow/.test(w)));
  ok("ordinary regex does not warn", P.vet("rule A { strings: $r = /ab[0-9]{2,4}c/ condition: $r }").warnings.length === 0);

  /* the decision */
  let r = await P.check(GOOD, { expected: h, requirePin: true });
  ok("pinned and matching loads", r.ok && r.pinned && r.matched === true && r.sha256 === h, r);
  r = await P.check(GOOD, { expected: sha(GOOD + " ") });
  ok("mismatch refuses and names both hashes", !r.ok && r.matched === false && /mismatch/i.test(r.error) && r.error.indexOf(h) > -1, r.error);
  r = await P.check(GOOD, { requirePin: true });
  ok("download without a pin refused", !r.ok && /needs the SHA-256/.test(r.error) && r.sha256 === h, r.error);
  r = await P.check(GOOD, {});
  ok("local file without a pin loads, marked unpinned", r.ok && !r.pinned && r.matched === null, r);
  r = await P.check(GOOD, { expected: "12345" });
  ok("malformed pin refused", !r.ok && /not a SHA-256/.test(r.error), r.error);
  r = await P.check("garbage", { expected: sha("garbage") });
  ok("matching hash does not override vetting errors", !r.ok && r.matched === true && /No rules/.test(r.error), r.error);
  r = await P.check(GOOD, { expected: "sha256:" + h.toUpperCase() + "  pack.yar" });
  ok("pin pasted in sha256sum style works", r.ok, r.error);

  /* what the page loads is what the matcher can read */
  const parsed = Y.parse(GOOD); ok("good pack parses in the matcher", parsed.rules.length === 2 && parsed.errors.length === 0, parsed);
  const sample = fs.readFileSync(path.join(R, "analyze_packs", "argos_sample.yar"), "utf8"); r = await P.check(sample, {});
  ok("shipped sample pack vets clean", r.ok && r.vet.warnings.length === 0, r);

  /* tools/pack_hash.py agrees with the page */
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "argos-pk-")), f = path.join(tmp, "pack.yar"); fs.writeFileSync(f, GOOD);
  const o = cp.spawnSync("python3", [path.join(R, "tools", "pack_hash.py"), f, "--write"], { encoding: "utf8" });
  ok("pack_hash.py prints the same hash", o.status === 0 && o.stdout.trim() === h + "  pack.yar", o.stdout + o.stderr);
  ok("pack_hash.py sidecar is accepted as a pin", P.normHash(fs.readFileSync(f + ".sha256", "utf8")) === h);
  console.log(n + " checks, " + fails + " failure(s)"); console.log(fails ? "FAIL" : "PASS"); process.exit(fails ? 1 : 0);
})();
