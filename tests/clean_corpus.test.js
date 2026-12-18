/* Regression test against clean code: the analyzer must stay quiet on ordinary software.
   Corpus: this site's own scripts (always) plus any folders named in CLEAN_CORPUS (path-separator separated), for example
     CLEAN_CORPUS=/usr/lib/python3.10:/usr/share/javascript node tests/clean_corpus.test.js
   Rules: no clean file may reach "high"; a file reaching "suspicious" or "high" must be listed in tests/clean_corpus_allow.json with a reviewed reason
   (code that holds detection patterns on purpose, such as the analyzer itself, is listed there); at most 1% of the extra corpus may be "suspicious". Run it after every rule change.
   Files that contain malware samples on purpose (tests, fixtures, rule files, backups) are skipped. */
const fs = require("fs"), path = require("path"), R = path.join(__dirname, "..");
const A = require(path.join(R, "analyze_engine.js")); try { require(path.join(R, "analyze_extra.js")); } catch (e) { }
const cfg = JSON.parse(fs.readFileSync(path.join(R, "analyze_rules.json"), "utf8")), allowFile = path.join(__dirname, "clean_corpus_allow.json");
const allow = fs.existsSync(allowFile) ? JSON.parse(fs.readFileSync(allowFile, "utf8")) : {};
const EXT = /\.(?:py|js|mjs|cjs|sh|bash|ps1|bat|cmd|vbs|php|pl|rb)$/i, SKIP = /(?:^|[\\/])(?:\.git|__pycache__|node_modules|_backup_nav|analyze_fixtures|tests|data|\.cache)(?:[\\/]|$)/;
let n = 0, fails = 0; const ok = (name, cond, extra) => { n++; if (!cond) { fails++; console.log("FAIL", name, extra === undefined ? "" : (typeof extra === "string" ? extra : JSON.stringify(extra).slice(0, 400))); } };

function walk(dir, depth, files, skip) { if (depth > 8 || files.length > 8000) return; let es; try { es = fs.readdirSync(dir, { withFileTypes: true }); } catch (e) { return; } es.forEach(e => { const p = path.join(dir, e.name); if (e.isDirectory()) { if (!(skip && SKIP.test(p.replace(dir, "")))) walk(p, depth + 1, files, skip); } else if (e.isFile() && EXT.test(e.name)) files.push(p); }); }
function scan(files, root) {
  const out = { total: 0, byLevel: {}, flagged: [] };
  files.forEach(f => { let st; try { st = fs.statSync(f); } catch (e) { return; } if (st.size > 1.5e6 || st.size < 20) return; let t; try { t = fs.readFileSync(f, "utf8"); } catch (e) { return; } if (/\0/.test(t.slice(0, 2000))) return;
    out.total++; const r = A.analyzeText(t, { cfg, name: path.basename(f) }), lv = r.verdict.level; out.byLevel[lv] = (out.byLevel[lv] || 0) + 1;
    if (lv === "suspicious" || lv === "high") out.flagged.push({ file: path.relative(root, f).replace(/\\/g, "/"), level: lv, ids: r.findings.filter(x => x.sev !== "info").map(x => x.id) }); });
  return out;
}

/* the site's own code */
const own = []; walk(R, 0, own, true); const o = scan(own, R);
ok("site code: scanned some files", o.total >= 5, o.total);
o.flagged.forEach(f => { const al = allow[f.file]; ok("site file " + f.file + " is " + f.level + " [" + f.ids.join(", ") + "]: fix the rule or list it in tests/clean_corpus_allow.json with a reason", al && al.reason && f.ids.every(i => al.ids.indexOf(i) > -1)); });
console.log("site code: " + o.total + " files, " + JSON.stringify(o.byLevel));

/* optional wider corpus */
(process.env.CLEAN_CORPUS || "").split(path.delimiter).filter(Boolean).forEach(root => {
  const files = []; walk(root, 0, files, false); const c = scan(files, root);
  console.log("corpus " + root + ": " + c.total + " files, " + JSON.stringify(c.byLevel));
  ok("corpus " + root + ": none highly suspicious", !c.flagged.some(f => f.level === "high"), c.flagged.filter(f => f.level === "high"));
  ok("corpus " + root + ": under 1% suspicious", c.total === 0 || c.flagged.length / c.total <= 0.01, { flagged: c.flagged.length, of: c.total, sample: c.flagged.slice(0, 5) });
});
console.log(n + " checks, " + fails + " failure(s)"); console.log(fails ? "FAIL" : "PASS"); process.exit(fails ? 1 : 0);
