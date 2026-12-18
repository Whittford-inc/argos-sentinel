#!/usr/bin/env node
/* Rule-quality report for analyze_rules.json. Run from the site folder:
     node tools/rule_quality.js            human-readable report, exit 1 when a hard problem is found
     node tools/rule_quality.js --json     machine-readable report
   Hard problems (exit 1): a rule's example does not match it, its near-miss (benign look-alike) does match it,
   a regular expression does not compile, or a rule that takes more than 2 s on hostile input.
   Softer notes: slow rules (over 200 ms), rules with no near-miss sample, rules that never fire on the realistic fixtures,
   pairs of rules whose examples trigger each other (possible duplicates), and unbounded wildcards. */
const fs = require("fs"), path = require("path"), R = path.join(__dirname, "..");
const A = require(path.join(R, "analyze_engine.js")), cfg = JSON.parse(fs.readFileSync(path.join(R, "analyze_rules.json"), "utf8"));
const json = process.argv.indexOf("--json") > -1, rules = cfg.rules, out = { rules: rules.length, hard: [], notes: [], slow: [], noNear: [], unproven: [], overlap: [], unbounded: [], nested: [] };
const one = r => ({ rules: [r], binary_skip: [] });
function fires(r, text, lang) { try { return A.scanRules(text, one(r), { lang: lang || "unknown", budgetMs: 60000 }).some(f => f.id === r.id); } catch (e) { return false; } }

/* 1. examples, near-misses, compile */
rules.forEach(r => {
  try { new RegExp(r.re, (r.flags == null ? "i" : r.flags) + "g"); } catch (e) { out.hard.push(r.id + ": regex does not compile (" + e.message + ")"); return; }
  if (!fires(r, r.ex)) out.hard.push(r.id + ": its own example does not match");
  if (r.near == null) out.noNear.push(r.id); else if (fires(r, r.near)) out.hard.push(r.id + ": the near-miss sample matches (the rule is too broad): " + JSON.stringify(r.near.slice(0, 80)));
  if (/\([^()]*[+*][^()]*\)[+*]/.test(r.re.replace(/\\./g, ""))) out.nested.push(r.id);
  if (/(?:\.\*|\[\\s\\S\]\*|\[\^[^\]]*\]\*)/.test(r.re) && !/\{\d/.test(r.re)) out.unbounded.push(r.id);
});

/* 2. timing on hostile text */
const big = n => "a".repeat(n), HOSTILE = [big(1e6), " ".repeat(1e6), "x=1;".repeat(250000), ("QUJD".repeat(5000) + "\n").repeat(50), "\\x41".repeat(200000), ("( " + "A".repeat(80)).repeat(12000)];
rules.forEach(r => {
  const inputs = HOSTILE.concat([(r.ex + "\n").repeat(Math.ceil(1e6 / (r.ex.length + 1))), r.ex.slice(0, Math.max(3, r.ex.length >> 1)).repeat(Math.ceil(1e6 / Math.max(3, r.ex.length >> 1)))]);
  let worst = 0; inputs.forEach(t => { const t0 = Date.now(); try { A.scanRules(t.slice(0, 1e6), one(r), { lang: "unknown", budgetMs: 60000 }); } catch (e) { } worst = Math.max(worst, Date.now() - t0); });
  if (worst > 2000) out.hard.push(r.id + ": " + worst + " ms on hostile input"); else if (worst > 200) out.slow.push({ id: r.id, ms: worst });
});
out.slow.sort((a, b) => b.ms - a.ms);

/* 3. which rules never fire on realistic fixtures, and which pairs look duplicated */
const FX = path.join(R, "analyze_fixtures"), fx = fs.existsSync(FX) ? fs.readdirSync(FX).filter(f => /\.txt$/.test(f)).map(f => fs.readFileSync(path.join(FX, f), "utf8")) : [], seen = {};
fx.forEach(t => A.scanRules(t, cfg, { lang: "unknown" }).forEach(f => { seen[f.id] = (seen[f.id] || 0) + 1; }));
out.unproven = rules.filter(r => !seen[r.id]).map(r => r.id);
const fireMat = {}; rules.forEach(r => { fireMat[r.id] = {}; rules.forEach(q => { if (q.id !== r.id && fires(q, r.ex)) fireMat[r.id][q.id] = 1; }); });
rules.forEach(r => Object.keys(fireMat[r.id]).forEach(q => { if (q > r.id && fireMat[q] && fireMat[q][r.id]) out.overlap.push([r.id, q]); }));

if (json) { console.log(JSON.stringify(out, null, 1)); } else {
  console.log("Rule quality report: " + out.rules + " rules");
  console.log("  hard problems: " + out.hard.length); out.hard.forEach(x => console.log("    FAIL " + x));
  console.log("  near-miss coverage: " + (out.rules - out.noNear.length) + "/" + out.rules + (out.noNear.length ? "  (missing: " + out.noNear.join(", ") + ")" : ""));
  console.log("  slow on hostile input (>200 ms): " + (out.slow.length ? out.slow.map(s => s.id + " " + s.ms + "ms").join(", ") : "none"));
  console.log("  no realistic fixture triggers: " + out.unproven.length + (out.unproven.length ? "  (" + out.unproven.slice(0, 30).join(", ") + (out.unproven.length > 30 ? ", …" : "") + ")" : ""));
  console.log("  mutually triggering example pairs (check for duplicates): " + (out.overlap.length ? out.overlap.map(p => p.join(" + ")).join("; ") : "none"));
  console.log("  nested quantifiers (looks risky; the timing test above is what decides): " + (out.nested.length ? out.nested.join(", ") : "none"));
  console.log("  rules with unbounded wildcards: " + (out.unbounded.length ? out.unbounded.join(", ") : "none"));
  console.log(out.hard.length ? "FAIL" : "PASS");
}
process.exit(out.hard.length ? 1 : 0);
