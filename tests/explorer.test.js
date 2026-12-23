const assert = require("assert"), X = require("../argos_explorer.js");
const ont = { objects: [
  { id: "actor:G1", type: "actor", name: "Alpha", deg: 2, url: "https://attack.mitre.org/groups/G0001/" },
  { id: "alias:al", type: "alias", name: "Al Group", deg: 1 },
  { id: "technique:T1059.001", type: "technique", name: "PowerShell", deg: 3, url: "https://attack.mitre.org/techniques/T1059/001/" },
  { id: "actor:G2", type: "actor", name: "Bravo", deg: 2 },
  { id: "actor:G3", type: "actor", name: "Charlie", deg: 1 },
  { id: "tool:rat", type: "tool", name: "Rat", deg: 2 }],
  links: [
  { a: 0, b: 1, type: "aliased-as", kind: "documented", src: ["https://x"], rule: "r" },
  { a: 0, b: 2, type: "uses", kind: "documented", src: ["https://x"], rule: "r" },
  { a: 3, b: 2, type: "uses", kind: "documented", src: ["https://x"], rule: "r" },
  { a: 3, b: 5, type: "uses", kind: "documented", src: ["https://x"], rule: "r" },
  { a: 4, b: 5, type: "shares-with", kind: "inferred", src: ["https://x"], rule: "r", score: 40 }] };
const G = X.build(ont);
assert.strictEqual(X.search(G, "T1059.001")[0].i, 2, "ATT&CK id resolves");
assert.strictEqual(X.search(G, "G0001")[0].i, 0, "group id from url resolves");
assert.strictEqual(X.search(G, "al group")[0].i, 0, "alias resolves to the actor");
assert.strictEqual(X.search(G, "al group")[0].why.indexOf("alias"), 0);
assert.strictEqual(X.search(G, "zzz").length, 0, "no match is empty, not padded");
let p = X.findPath(G, 0, 3, {});
assert.deepStrictEqual(p.path.map(x => x.obj), [0, 2, 3]); assert.strictEqual(p.weakest, "documented");
assert.strictEqual(X.findPath(G, 0, 3, { hubMax: 2 }), null, "hub technique (deg 3) is not crossed");
assert.ok(X.findPath(G, 0, 2, { hubMax: 2 }), "hub as end point is allowed");
p = X.findPath(G, 0, 4, {}); assert.strictEqual(p.weakest, "inferred");
assert.ok(/inferred, not proof/.test(X.pathLabel(p.weakest)));
assert.strictEqual(X.findPath(G, 0, 4, { kinds: { documented: 1 } }), null, "kind filter excludes inferred hop");
assert.strictEqual(X.neighbours(G, 3, { documented: 1 }).length, 2);
assert.strictEqual(X.neighbours(G, 4, { documented: 1 }).length, 0);
console.log("explorer.test.js: all checks pass");
