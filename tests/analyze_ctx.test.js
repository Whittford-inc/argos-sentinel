/* Every rule must still fire when its example sits among ordinary lines (analyze_fixtures/ctx_*.txt), and the filler lines alone must never fire anything.
   Regenerate the fixtures after adding rules:  python tests/make_ctx_fixtures.py */
const fs = require("fs"), path = require("path"), R = path.join(__dirname, "..");
const A = require(path.join(R, "analyze_engine.js")), cfg = JSON.parse(fs.readFileSync(path.join(R, "analyze_rules.json"), "utf8")), FX = path.join(R, "analyze_fixtures");
let n = 0, fails = 0; const ok = (name, cond, extra) => { n++; if (!cond) { fails++; console.log("FAIL", name, extra === undefined ? "" : JSON.stringify(extra).slice(0, 300)); } };
const expFile = path.join(FX, "ctx_expected.json"); ok("ctx_expected.json exists (run tests/make_ctx_fixtures.py)", fs.existsSync(expFile));
if (fs.existsSync(expFile)) {
  const exp = JSON.parse(fs.readFileSync(expFile, "utf8"));
  Object.keys(exp).forEach(f => { const t = fs.readFileSync(path.join(FX, f), "utf8"), got = A.scanRules(t, cfg, { lang: "unknown" }).map(x => x.id); exp[f].forEach(id => ok("rule " + id + " fires inside " + f, got.indexOf(id) > -1)); });
  const covered = {}; Object.values(exp).forEach(a => a.forEach(i => covered[i] = 1)); cfg.rules.forEach(r => ok("rule " + r.id + " has a context fixture (regenerate fixtures)", covered[r.id]));
}
const filler = ["# housekeeping notes for the nightly job", "echo \"starting report\"", "Write-Host 'collecting file names'", "print('reading the config file')", "// end of the helper section", "REM this section only prints a message", "$total = 0", "for i in 1 2 3; do echo $i; done", "x = [1, 2, 3]", "' sample comment line"].join("\n");
ok("filler alone triggers nothing", A.scanRules(filler, cfg, { lang: "unknown" }).length === 0);
console.log(n + " checks, " + fails + " failure(s)"); console.log(fails ? "FAIL" : "PASS"); process.exit(fails ? 1 : 0);
