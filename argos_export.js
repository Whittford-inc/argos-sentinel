/* Argos export: STIX 2.1 bundle, MISP event, ATT&CK Navigator layer and CSV for a selection of actors.
   Pure functions, no DOM, no network: works in the browser (window.ArgosExport) and in node (module.exports).
   Input D = { links: actor_links.json, origin: actor_origin.json, reporting: actor_reporting.json, corr: correlations.json }.
   Honesty: everything derived (shared techniques, correlations) is exported as low-confidence "related-to" with an
   "inferred, not proof" description. Reported origin is exported as a custom x_argos_ property, a report, not proof. */
(function (root) {
  "use strict";
  var NS = "argos-sentinel/2026";
  var CREATED = "2026-01-01T00:00:00.000Z";           // fixed so bundles are reproducible; real dates go in x_argos_asof
  // Deterministic UUID (version-5 style, built from a 128-bit FNV-1a mix); stable across runs so re-imports dedupe.
  function h32(s, seed) { var h = seed >>> 0; for (var i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619) >>> 0; } return h >>> 0; }
  function uuid(s) {
    var seeds = [2166136261, 3339675911, 1013904242, 2654435761], x = "";
    for (var i = 0; i < 4; i++) x += ("00000000" + h32(NS + "|" + s + "|" + i, seeds[i]).toString(16)).slice(-8);
    return x.slice(0, 8) + "-" + x.slice(8, 12) + "-5" + x.slice(13, 16) + "-" + "89ab"[parseInt(x[16], 16) & 3] + x.slice(17, 20) + "-" + x.slice(20, 32);
  }
  function sid(type, key) { return type + "--" + uuid(type + "|" + key); }
  function pick(D, ids) {
    var gs = (D.links && D.links.groups) || [], by = {}; gs.forEach(function (g) { by[g.id] = g; });
    var out = []; (ids || []).forEach(function (i) { if (by[i]) out.push(by[i]); }); return out;
  }
  function origin(D, id) { var o = ((D.origin || {}).groups || {})[id] || {}; return { cc: o.cc || [], sp: o.sp || [] }; }
  function arts(D, id) { var a = ((D.reporting || {}).actors || {})[id]; return (a && a.articles) || []; }
  function techName(D, t) { return ((D.links || {}).tech || {})[t] || t; }
  function tactics(D, t) { return ((D.links || {}).tt || {})[t] || []; }
  function techUrl(t) { return "https://attack.mitre.org/techniques/" + t.replace(".", "/") + "/"; }
  function softIdx(D) { var m = {}; (((D.links || {}).soft) || []).forEach(function (s) { m[s.n] = s; }); return m; }
  function corrFor(D, ids) {
    var set = {}; ids.forEach(function (i) { set[i] = 1; });
    return (((D.corr || {}).links) || []).filter(function (l) { return set[l.a] && set[l.b]; });
  }
  function rel(src, tgt, kind, extra) {
    var r = { type: "relationship", spec_version: "2.1", id: sid("relationship", src + "|" + kind + "|" + tgt), created: CREATED, modified: CREATED, relationship_type: kind, source_ref: src, target_ref: tgt };
    for (var k in (extra || {})) r[k] = extra[k]; return r;
  }

  function toSTIX(D, ids) {
    var gs = pick(D, ids), sw = softIdx(D), objs = [], seen = {};
    var ident = { type: "identity", spec_version: "2.1", id: sid("identity", "argos"), created: CREATED, modified: CREATED, name: "Argos Sentinel", identity_class: "system", description: "Export from Argos Sentinel. Links marked inferred are leads for review, not proof." };
    function add(o) { if (!seen[o.id]) { seen[o.id] = 1; o.created_by_ref = ident.id; objs.push(o); } }
    var gid = {};
    gs.forEach(function (g) {
      var o = origin(D, g.id), id = sid("intrusion-set", g.id); gid[g.id] = id;
      add({ type: "intrusion-set", spec_version: "2.1", id: id, created: CREATED, modified: CREATED, name: g.n, aliases: (g.a || []).slice(),
        external_references: [{ source_name: "mitre-attack", external_id: g.id, url: g.u }],
        x_argos_reported_origin: o.cc, x_argos_reported_sponsor: o.sp, x_argos_origin_note: "Reported, not proof." });
      (g.t || []).forEach(function (t) {
        var tid = sid("attack-pattern", t);
        add({ type: "attack-pattern", spec_version: "2.1", id: tid, created: CREATED, modified: CREATED, name: techName(D, t),
          external_references: [{ source_name: "mitre-attack", external_id: t, url: techUrl(t) }],
          kill_chain_phases: tactics(D, t).map(function (p) { return { kill_chain_name: "mitre-attack", phase_name: p }; }) });
        add(rel(id, tid, "uses", { description: "Listed for this group in MITRE ATT&CK.", confidence: 85 }));
      });
      (g.s || []).forEach(function (s) {
        var m = sw[s], mid = sid("malware", s);
        add({ type: (m && m.k === "tool") ? "tool" : "malware", spec_version: "2.1", id: (m && m.k === "tool") ? sid("tool", s) : mid, created: CREATED, modified: CREATED, name: s, is_family: true,
          external_references: m && m.u ? [{ source_name: "mitre-attack", external_id: m.id, url: m.u }] : undefined });
        add(rel(id, (m && m.k === "tool") ? sid("tool", s) : mid, "uses", { description: "Listed for this group in MITRE ATT&CK.", confidence: 85 }));
      });
      arts(D, g.id).forEach(function (a) {
        if (!a.u) return;                                             // no source link, not exported
        var rid = sid("report", a.u);
        add({ type: "report", spec_version: "2.1", id: rid, created: CREATED, modified: CREATED, name: a.t || a.u, published: (a.d || "2026-01-01") + "T00:00:00.000Z",
          report_types: ["threat-report"], object_refs: [id], external_references: [{ source_name: a.p || "source", url: a.u }] });
      });
    });
    corrFor(D, ids).forEach(function (l) {
      add(rel(gid[l.a], gid[l.b], "related-to", { confidence: 15, description: "INFERRED, NOT PROOF. " + (l.why || "") + " Score " + l.score + " (" + (l.rule || "rule") + ").", x_argos_kind: "inferred", x_argos_sources: l.sources || [] }));
    });
    // strip undefined
    objs.forEach(function (o) { Object.keys(o).forEach(function (k) { if (o[k] === undefined) delete o[k]; }); });
    return { type: "bundle", id: sid("bundle", (ids || []).join(",")), objects: [ident].concat(objs) };
  }

  function toMISP(D, ids, dateStr) {
    var gs = pick(D, ids), attrs = [], tags = {}, objs = [];
    gs.forEach(function (g) {
      tags['misp-galaxy:mitre-intrusion-set="' + g.n + ' - ' + g.id + '"'] = 1;
      attrs.push({ type: "link", category: "External analysis", value: g.u, comment: "MITRE ATT&CK group page for " + g.n, to_ids: false });
      (g.t || []).forEach(function (t) { tags['misp-galaxy:mitre-attack-pattern="' + techName(D, t) + ' - ' + t + '"'] = 1; });
      (g.s || []).forEach(function (s) { attrs.push({ type: "text", category: "Other", value: s, comment: "Tool or malware listed for " + g.n + " in MITRE ATT&CK", to_ids: false }); });
      arts(D, g.id).forEach(function (a) { if (a.u) attrs.push({ type: "link", category: "External analysis", value: a.u, comment: (a.t || "") + " (" + (a.d || "undated") + "); reported, not proof", to_ids: false }); });
    });
    return { Event: { uuid: uuid("misp|" + (ids || []).join(",")), info: "Argos Sentinel export: " + gs.map(function (g) { return g.n; }).join(", "), date: dateStr || "2026-01-01",
      threat_level_id: "4", analysis: "0", distribution: "0", published: false, Attribute: attrs,
      Tag: Object.keys(tags).map(function (n) { return { name: n }; }).concat([{ name: 'tlp:clear' }, { name: 'argos:link-kind="inferred"' }]) } };
  }

  function toNavigator(D, ids, name) {
    var gs = pick(D, ids), cnt = {}, who = {};
    gs.forEach(function (g) { (g.t || []).forEach(function (t) { cnt[t] = (cnt[t] || 0) + 1; (who[t] = who[t] || []).push(g.n); }); });
    var tech = Object.keys(cnt).sort().map(function (t) {
      var o = { techniqueID: t, score: cnt[t], comment: "Used by: " + who[t].join(", ") + " (MITRE ATT&CK)", enabled: true };
      if (t.indexOf(".") > -1) o.showSubtechniques = false; return o; });
    var max = Math.max.apply(null, tech.map(function (x) { return x.score; }).concat([1]));
    return { name: name || ("Argos selection (" + gs.length + " actors)"), versions: { attack: "16", navigator: "5.1.0", layer: "4.5" }, domain: "enterprise-attack",
      description: "Techniques listed in MITRE ATT&CK for the selected groups. Score = number of selected groups using it.",
      sorting: 3, layout: { layout: "side", showID: true, showName: true }, hideDisabled: false, techniques: tech,
      gradient: { colors: ["#2b3a55", "#d9a441"], minValue: 0, maxValue: max }, legendItems: [], showTacticRowBackground: false, selectTechniquesAcrossTactics: true };
  }

  function csvCell(v) {
    var s = v == null ? "" : String(v);
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;                           // spreadsheet formula guard
    return /[",\n\r]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
  }
  function toCSV(D, ids) {
    var rows = [["actor_id", "actor", "aliases", "reported_origin", "reported_sponsor", "kind", "item_id", "item_name", "detail", "source_url", "link_kind"]];
    pick(D, ids).forEach(function (g) {
      var o = origin(D, g.id), base = [g.id, g.n, (g.a || []).join("; "), o.cc.join("; "), o.sp.join("; ")];
      (g.t || []).forEach(function (t) { rows.push(base.concat(["technique", t, techName(D, t), tactics(D, t).join("; "), techUrl(t), "documented"])); });
      (g.s || []).forEach(function (s) { var m = softIdx(D)[s]; rows.push(base.concat(["tool", m ? m.id : "", s, m ? m.k : "", m ? m.u : g.u, "documented"])); });
      arts(D, g.id).forEach(function (a) { if (a.u) rows.push(base.concat(["article", "", a.t || "", a.d || "", a.u, "reported"])); });
    });
    corrFor(D, ids).forEach(function (l) { rows.push([l.a, l.an, "", "", "", "correlation", l.b, l.bn, "score " + l.score + "; " + (l.why || ""), (l.sources || [])[0] || "", "inferred, not proof"]); });
    return rows.map(function (r) { return r.map(csvCell).join(","); }).join("\r\n") + "\r\n";
  }

  var api = { toSTIX: toSTIX, toMISP: toMISP, toNavigator: toNavigator, toCSV: toCSV, uuid: uuid };
  if (typeof module !== "undefined" && module.exports) module.exports = api; else root.ArgosExport = api;
})(typeof window !== "undefined" ? window : this);
