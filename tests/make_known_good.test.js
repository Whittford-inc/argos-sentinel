/* Builds known-good shards with tools/make_known_good.py in a temp folder, then checks the page's lookup finds them
   (so the Python shard rule and the JavaScript one cannot drift apart). Needs python3. Run: node tests/make_known_good.test.js */
"use strict";
const fs = require("fs"), os = require("os"), path = require("path"), cp = require("child_process"), crypto = require("crypto");
const AN = require("../analyze_engine.js");
require("../analyze_extra.js");
let n = 0, bad = 0;
function ok(name, c, d) { n++; if (!c) { bad++; console.log("FAIL " + name + (d ? "  " + d : "")); } }
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "argos-kg-")), src = path.join(tmp, "src"), out = path.join(tmp, "out");
fs.mkdirSync(path.join(src, "sub"), { recursive: true });
fs.writeFileSync(path.join(src, "a.exe"), Buffer.from("MZ trusted program one"));
fs.writeFileSync(path.join(src, "sub", "b.dll"), Buffer.from("trusted library two"));
fs.writeFileSync(path.join(src, "notes.txt"), "not hashed when --ext is used");
const tool = path.join(__dirname, "..", "tools", "make_known_good.py");
function run(args) { return cp.spawnSync("python3", [tool, "--out", out].concat(args), { encoding: "utf8" }); }
const sha = (b, a) => crypto.createHash(a).update(b).digest("hex");
const a = fs.readFileSync(path.join(src, "a.exe")), b = fs.readFileSync(path.join(src, "sub", "b.dll"));

let r = run(["--dir", src, "--ext", "exe,dll", "--source", "test baseline", "--dry-run"]);
ok("dry run succeeds", r.status === 0 && /dry run/.test(r.stdout), r.stderr);
ok("dry run writes nothing", !fs.existsSync(out));
r = run(["--dir", src, "--ext", "exe,dll", "--source", "test baseline"]);
ok("build succeeds", r.status === 0, r.stderr + r.stdout);
ok("six hashes (3 per file)", /6 hashes read/.test(r.stdout), r.stdout);
const files = fs.readdirSync(out);
ok("shard files are two hex digits", files.length > 0 && files.every(f => /^[0-9a-f]{2}\.json$/.test(f)), files.join());

const fetchJSON = u => { const f = path.join(out, path.basename(u)); return fs.existsSync(f) ? Promise.resolve(JSON.parse(fs.readFileSync(f, "utf8"))) : Promise.resolve(null); };
async function main() {
  for (const [lbl, buf, nm] of [["exe", a, "a.exe"], ["dll", b, "sub/b.dll"]]) {
    for (const alg of ["sha256", "sha1", "md5"]) {
      const res = { hashes: { [alg]: sha(buf, alg) } };
      await AN.checkKnownGood(res, fetchJSON, {});
      ok(lbl + " found by " + alg, res.knownGood && res.knownGood.name === nm && res.knownGood.source === "test baseline", JSON.stringify(res.knownGood));
    }
  }
  const miss = { hashes: { sha256: sha(Buffer.from("something else"), "sha256") } };
  await AN.checkKnownGood(miss, fetchJSON, {});
  ok("unknown hash is not matched", !miss.knownGood);
  // merge keeps old entries, adds new
  fs.writeFileSync(path.join(tmp, "list.csv"), "# comment\n" + sha(Buffer.from("listed file"), "sha256") + ',"Vendor Tool 1.0"\nnot a hash line\n');
  r = run(["--list", path.join(tmp, "list.csv"), "--source", "vendor list"]);
  ok("list import succeeds", r.status === 0 && /1 hashes read/.test(r.stdout), r.stdout + r.stderr);
  const res2 = { hashes: { sha256: sha(Buffer.from("listed file"), "sha256") } };
  await AN.checkKnownGood(res2, fetchJSON, {});
  ok("listed hash found with its name", res2.knownGood && res2.knownGood.name === "Vendor Tool 1.0" && res2.knownGood.source === "vendor list", JSON.stringify(res2.knownGood));
  const res3 = { hashes: { sha256: sha(a, "sha256") } };
  await AN.checkKnownGood(res3, fetchJSON, {});
  ok("earlier entries survive a merge", !!res3.knownGood);
  // size guard
  r = run(["--list", path.join(tmp, "list.csv"), "--max-total-mb", "0.0000001"]);
  ok("size guard refuses", r.status === 3 && /refusing/.test(r.stderr), r.stderr);
  r = run(["--stats"]);
  ok("stats reports counts", /\d+ hashes in \d+ shards/.test(r.stdout), r.stdout);
  r = run(["--dir", path.join(tmp, "missing")]);
  ok("missing folder is an error", r.status === 2);
  console.log(n + " checks, " + bad + " failure(s)"); console.log(bad ? "FAIL" : "PASS");
  process.exit(bad ? 1 : 0);
}
main();
