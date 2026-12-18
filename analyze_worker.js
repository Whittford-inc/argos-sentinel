/* Web Worker for the Argos analyzer page: runs the engine off the main thread so a large file never freezes the page.
   It receives bytes or text, never touches the network and never runs anything. */
importScripts("analyze_engine.js", "analyze_fuzzy.js", "analyze_yara.js", "analyze_formats.js", "analyze_docs.js", "analyze_extra.js");
var A = self.ArgosAnalyze, P = self.ArgosAnalyzeParts || {};
function reply(id, r) { try { postMessage({ id: id, result: r }); } catch (e) { postMessage({ id: id, error: "The result could not be sent back: " + e.message }); } }
function fail(id, e) { postMessage({ id: id, error: String(e && e.message || e) }); }
self.onmessage = function (e) {
  var d = e.data;
  try {
    var o = { cfg: d.cfg, name: d.name, lang: d.lang };
    if (d.yara && P.yara) o.yara = P.yara.parse(d.yara).rules;
    if (d.op === "text") { var r = A.analyzeText(d.text, o); r.name = d.name || ""; reply(d.id, r); }
    else A.analyzeBytes(new Uint8Array(d.buf), o).then(function (r) { reply(d.id, r); }, function (er) { fail(d.id, er); });
  } catch (er) { fail(d.id, er); }
};
