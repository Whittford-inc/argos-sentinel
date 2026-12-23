/* Tests for investigate_plus.js: email triage, bulk lookup, exposure check, lookup verdict, cases and draft rules.
   Run from the repo root: node tests/investigate_plus.test.js (needs jsdom; set JSDOM_DIR to the folder holding node_modules/jsdom). No network. */
const path = require("path"), fs = require("fs"), R = path.join(__dirname, "..");
let JD; try { JD = require("jsdom"); } catch (e) { JD = require(path.join(process.env.JSDOM_DIR || path.join(process.env.HOME || "", "t"), "node_modules", "jsdom")); }
const { JSDOM, VirtualConsole } = JD;
let n = 0, fails = 0; const ok = (name, c, x) => { n++; if (!c) { fails++; console.log("FAIL", name, x === undefined ? "" : String(x).slice(0, 300)); } };
const root = "http://127.0.0.1:1/", errs = [], vc = new VirtualConsole(); vc.on("jsdomError", e => { const m = String(e.message); if (!/navigation|Could not load|not implemented/i.test(m)) errs.push(m); });
let html = fs.readFileSync(path.join(R, "investigate.html"), "utf8").replace(/<script src="([^"?]+)[^"]*"><\/script>/g, (m, f) => { if (/argos_(nav|footer)\.js/.test(f)) return ""; try { return "<script>" + fs.readFileSync(path.join(R, f), "utf8").replace(/<\/script>/g, "<\\/script>") + "</script>"; } catch (e) { return m; } });
const dom = new JSDOM(html, { url: root + "investigate.html", runScripts: "dangerously", pretendToBeVisual: true, virtualConsole: vc, beforeParse(w) {
  w.fetch = u => { u = String(u).replace(root, "").split("#")[0].split("?")[0]; if (/^https?:/.test(u)) return Promise.reject(new Error("no network in tests")); try { const t = fs.readFileSync(path.join(R, u), "utf8"); return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(JSON.parse(t)), text: () => Promise.resolve(t) }); } catch (e) { return Promise.resolve({ ok: false, status: 404, json: () => Promise.resolve(null), text: () => Promise.resolve("") }); } };
  w.scrollTo = () => {}; w.Element.prototype.scrollIntoView = function () {}; w.HTMLCanvasElement.prototype.getContext = () => null; w.matchMedia = w.matchMedia || (() => ({ matches: false, addListener() {}, addEventListener() {} }));
  w.TextEncoder = TextEncoder; w.TextDecoder = TextDecoder; Object.defineProperty(w, "crypto", { value: require("crypto").webcrypto, configurable: true }); w.prompt = () => "Test case"; w.confirm = () => true; w.URL.createObjectURL = () => "blob:x"; w.URL.revokeObjectURL = () => {};
  w.addEventListener("error", e => errs.push(e.message)); } });
const w = dom.window, d = w.document, sl = ms => new Promise(r => setTimeout(r, ms)), T = id => (d.getElementById(id) || { textContent: "" }).textContent.replace(/\s+/g, " ");
(async () => {
  await sl(2500);
  ok("four new tabs", ["email", "bulk", "exp", "cases"].every(k => d.getElementById("tb-" + k) && d.getElementById("pn-" + k)));
  d.getElementById("tb-email").click(); ok("email tab shows", !d.getElementById("pn-email").hidden && d.getElementById("pn-ind").hidden);
  d.getElementById("ip-em-txt").value = fs.readFileSync(path.join(__dirname, "fixtures", "phish_sample.eml"), "utf8"); d.getElementById("ip-em-go").click(); await sl(5000);
  const em = T("ip-em-out");
  ok("phishing verdict", /Likely phishing/.test(em), em.slice(0, 200)); ok("DMARC fail read", /DMARC fail/.test(em)); ok("real sender found", /real sender is micros0ft-support\.com/.test(em), em.slice(0, 600));
  ok("lookalike sender", /micros0ft-support\.com imitates the brand name microsoft/.test(em)); ok("Safe Links unwrapped", /unwrapped from Microsoft Safe Links/.test(em)); ok("Proofpoint unwrapped", /evil\.example\[\.\]org\/pay/.test(em));
  ok("risky attachment", /Risky attachment type: invoice\.html/.test(em)); ok("first external hop", /203\.0\.113\.77/.test(em)); ok("links defanged in the table", [...d.querySelectorAll("#ip-em-out code")].some(c => /hxxps:\/\/login\.micros0ft-support\[\.\]com/.test(c.textContent)));
  d.getElementById("tb-bulk").click(); d.getElementById("ip-bk-txt").value = "beacon to hxxp://evil[.]example[.]org/x and 8.8.8.8, also CVE-2025-29927 plus 192.168.1.5"; d.getElementById("ip-bk-go").click(); await sl(4000);
  const bk = T("ip-bk-out"); ok("bulk extracts 4", /4 indicators checked/.test(bk), bk.slice(0, 200)); ok("private address", /Private or reserved address/.test(bk)); ok("defanged display", /8\.8\.8\[\.\]8/.test(bk));
  d.getElementById("tb-exp").click(); d.getElementById("ip-ex-txt").value = "Fortinet FortiOS 7.2.4\ncpe:2.3:a:apache:tomcat:9.0.80:*:*:*:*:*:*:*\nSomething Unknown 1.0"; d.getElementById("ip-ex-go").click(); await sl(3000);
  const ex = T("ip-ex-out"); ok("exposure matches FortiOS", /Fortinet FortiOS 7\.2\.4/.test(ex) && /CVE-/.test(ex), ex.slice(0, 200)); ok("tomcat not matched to Apache HTTP Server", !/HTTP Server-Side Request Forgery/.test(ex));
  d.getElementById("tb-script").click(); d.getElementById("an-code").value = fs.readFileSync(path.join(R, "analyze_fixtures", "credential_theft.txt"), "utf8"); d.getElementById("an-run").click(); await sl(5000);
  const y = (d.getElementById("ip-yara") || {}).textContent || "", s = (d.getElementById("ip-sigma") || {}).textContent || "";
  ok("draft YARA", /^rule Argos_draft_/.test(y) && /condition:/.test(y), y.slice(0, 200)); ok("draft Sigma", /^title: DRAFT/.test(s) && /condition: selection/.test(s), s.slice(0, 200));
  const cb = d.querySelector(".ip-an [data-ipc] button"); if (cb) cb.click(); await sl(200);
  const C = JSON.parse(w.localStorage.getItem("argos.dl.cases") || "[]"); ok("case saved in the Data Lab store", C.length === 1 && C[0].items && C[0].items.length === 1, JSON.stringify(C).slice(0, 200));
  ok("no script errors", errs.length === 0, errs.join(" | "));
  console.log(n + " checks, " + fails + " failure(s)"); console.log(fails ? "FAIL" : "PASS"); w.close(); process.exit(fails ? 1 : 0);
})();
