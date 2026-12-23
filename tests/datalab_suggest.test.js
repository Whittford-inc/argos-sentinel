/* Data Lab suggestions: context detection, ranking, accept, and the real page with real data. Run: node tests/datalab_suggest.test.js */
const fs = require("fs"), path = require("path"), assert = require("assert");
const root = path.join(__dirname, "..");
let n = 0, bad = 0;
const t = (name, f) => { try { f(); n++; } catch (e) { bad++; console.log("FAIL", name, "-", e.message); } };
const fake = { document: null, fetch: async (u) => { const p = path.join(root, u); if (!fs.existsSync(p)) return { ok: false }; return { ok: true, json: async () => JSON.parse(fs.readFileSync(p, "utf8")) }; }, Event: class {}, __sgNoAuto: 1 };
const SG = require(path.join(root, "datalab_suggest.js"))(fake);
const Q = require(path.join(root, "datalab_query.js"));
(async () => {
  const idx = await SG.load();
  const labels = (s) => s.map((x) => x.label);
  const sug = (txt, caret) => SG.suggest(txt, caret == null ? txt.length : caret, idx);
  t("index has the main kinds", () => ["actor", "family", "country", "cve", "vendor", "tag", "sector", "attack"].forEach((k) => assert(idx[k].length > 5, k + " " + idx[k].length)));
  t("plain word finds actors", () => assert(labels(sug("apt2")).some((l) => /^APT2/i.test(l)), labels(sug("apt2")).join("|")));
  t("plain word finds a family", () => assert(labels(sug("qakb")).some((l) => /qakbot/i.test(l)), labels(sug("qakb")).join("|")));
  t("two letters offers the type prefix", () => assert(labels(sug("ac")).includes("actor:")));
  t("actor: lists actors", () => assert(sug("actor:laz").length > 0 && sug("actor:laz").every((s) => s.insert.indexOf("actor:") === 0)));
  t("a name with a space is quoted", () => { const s = sug("actor:lazarus"); const x = s.find((q) => /lazarus group/i.test(q.label)); assert(x && /^actor:"Lazarus Group"$/i.test(x.insert), JSON.stringify(s.map((q) => q.insert))); });
  t("cve: lists KEV ids", () => assert(sug("cve:CVE-2024-34").some((s) => /^cve:CVE-2024-34/i.test(s.insert))));
  t("country: lists countries", () => assert(labels(sug("country:ger")).includes("Germany")));
  t("last: lists windows", () => assert(labels(sug("last:")).join() === "last:7d,last:30d,last:90d,last:6m,last:1y"));
  t("type: lists types", () => assert(labels(sug("type:ac")).join() === "type:actor"));
  t("after a term and a space, offers operators", () => assert(labels(sug("LockBit ")).join() === "AND,OR,NOT,="));
  t("no operators at the start or after an operator", () => { assert.strictEqual(sug("").length, 0); assert.strictEqual(sug("LockBit AND ").length, 0); });
  t("operator words are offered while typing", () => assert(labels(sug("LockBit an")).includes("AND")));
  t("a leading minus is kept", () => { const s = sug("-ransom"); assert(s.length && s.every((x) => x.insert[0] === "-"), JSON.stringify(s.slice(0, 2))); });
  t("only the word at the caret changes", () => { const txt = "LockBit AND apt2 OR Iran", c = txt.indexOf("apt2") + 4; const s = sug(txt, c)[0]; const r = SG.apply(txt, c, s); assert(/^LockBit AND .+ OR Iran$/.test(r.text) && r.text.indexOf("OR Iran") > 0, r.text); });
  t("accepting a type prefix keeps typing", () => { const s = sug("ac").find((x) => x.label === "actor:"); const r = SG.apply("ac", 2, s); assert.strictEqual(r.text, "actor:"); assert.strictEqual(r.caret, 6); });
  t("inside quotes the whole phrase is the word", () => { const cx = SG.context('actor:"Lazarus Gr', 16); assert.strictEqual(cx.start, 0); });
  t("every accepted name still parses as a query", () => {
    ["apt2", "actor:laz", "country:ger", "cve:CVE-2024-34", "-ransom", "tag:cred"].forEach((txt) => {
      const s = sug(txt)[0]; if (!s) return; const r = SG.apply(txt, txt.length, s);
      assert.doesNotThrow(() => Q.parse(r.text.trim()), r.text);
    });
  });
  t("ip: domain: hash: give no names", () => ["ip:1.2", "domain:ex", "hash:ab"].forEach((q) => assert.strictEqual(sug(q).length, 0)));
  t("no more than 8", () => assert(sug("a").length <= 8 && sug("ma").length <= 8));

  /* the real page, with a real DOM */
  const { JSDOM } = require(path.join(process.env.HOME, "t", "node_modules", "jsdom"));
  const html = '<form id="sx-f"><input id="sx-q" type="search"><button>Search</button></form>';
  const dom = new JSDOM(html, { pretendToBeVisual: true, runScripts: "outside-only" });
  const w = dom.window; w.fetch = fake.fetch; w.__sgNoAuto = 1;
  const API = require(path.join(root, "datalab_suggest.js"))(w);
  API._set(idx);
  const h = API.attach(w.document); const inp = w.document.getElementById("sx-q"), box = w.document.getElementById("sx-sg");
  const type = (v) => new Promise((ok) => { inp.value = v; inp.setSelectionRange(v.length, v.length); inp.dispatchEvent(new w.Event("input", { bubbles: true })); setTimeout(ok, 30); });
  const key = (k) => { const e = new w.KeyboardEvent("keydown", { key: k, bubbles: true, cancelable: true }); inp.dispatchEvent(e); return e.defaultPrevented; };
  await type("actor:laz");
  t("the list opens with options", () => { assert(!box.hidden && box.children.length > 0); assert.strictEqual(inp.getAttribute("aria-expanded"), "true"); assert.strictEqual(box.getAttribute("role"), "listbox"); });
  t("Enter with nothing chosen is left alone (searches)", () => assert.strictEqual(key("Enter"), false));
  t("ArrowDown selects the first row", () => { assert.strictEqual(key("ArrowDown"), true); assert.strictEqual(box.children[0].getAttribute("aria-selected"), "true"); assert.strictEqual(inp.getAttribute("aria-activedescendant"), "sx-sg-0"); });
  t("Enter on a chosen row accepts it", () => { assert.strictEqual(key("Enter"), true); assert(/^actor:/.test(inp.value) && box.hidden, inp.value); });
  await type("ransomw"); t("Tab accepts the first row without choosing", () => { assert.strictEqual(key("Tab"), true); assert(inp.value.length > 7, inp.value); });
  await type("Iran"); key("Escape"); t("Escape closes", () => assert(box.hidden));
  await type(""); t("an empty box closes", () => assert(box.hidden));
  await type("Iran AN"); t("operators appear in the page list", () => assert(/AND/.test(box.textContent)));
  t("attach is only done once", () => assert.strictEqual(API.attach(w.document), null));
  console.log(n + " checks passed" + (bad ? ", " + bad + " FAILED" : ""));
  process.exit(bad ? 1 : 0);
})();
