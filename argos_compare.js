/* Map: compare countries. Ctrl+click (Cmd+click on a Mac) two or more countries on the globe and a side panel
   opens with a shared view: Overview, Political, Economic, People, Reserves, Crime, Wanted, Cyber, News, Predictions.
   Reads only files the site already publishes (country_facts.json, country_risk.json, hotsheets.json,
   relations_matrix.json, trade.json, country_news_full.json, predictions.json). Nothing is estimated: a missing figure is shown as missing. */
(function () {
  if (window.__argosCompare) return; window.__argosCompare = 1;
  var SEL = [], D = null, DP = null, TAB = "overview";
  var TABS = [["overview", "Overview"], ["political", "Political"], ["economic", "Economic"], ["people", "People"], ["reserves", "Reserves"],
    ["crime", "Crime"], ["wanted", "Wanted"], ["cyber", "Cyber"], ["news", "News"], ["predictions", "Predictions"]];
  var ALIAS = { "united states of america": "US", "w. sahara": "EH", "dem. rep. congo": "CD", "central african rep.": "CF", "s. sudan": "SS",
    "bosnia and herz.": "BA", "dominican rep.": "DO", "eq. guinea": "GQ", "czechia": "CZ", "côte d'ivoire": "CI", "solomon is.": "SB",
    "falkland is.": "FK", "eswatini": "SZ", "macedonia": "MK", "north macedonia": "MK", "fr. s. antarctic lands": "TF", "timor-leste": "TL",
    "lao pdr": "LA", "laos": "LA", "dem. rep. korea": "KP", "north korea": "KP", "korea": "KR", "south korea": "KR", "russia": "RU", "iran": "IR",
    "syria": "SY", "vietnam": "VN", "bolivia": "BO", "venezuela": "VE", "tanzania": "TZ", "moldova": "MD", "taiwan": "TW", "brunei": "BN",
    "kosovo": "XK", "palestine": "PS", "myanmar": "MM", "bahamas": "BS", "the bahamas": "BS", "gambia": "GM", "congo": "CG", "united kingdom": "GB",
    "turkey": "TR", "türkiye": "TR", "n. cyprus": "CY", "somaliland": "SO", "cyprus": "CY", "greenland": "GL", "puerto rico": "PR" };
  function J(u) { return fetch(u).then(function (r) { return r.ok ? r.json() : null; }).catch(function () { return null; }); }
  function load() {
    if (DP) return DP;
    DP = Promise.all(["country_facts.json", "country_risk.json", "hotsheets.json", "relations_matrix.json", "trade.json", "country_news_full.json", "predictions.json", "iso3.json"].map(J))
      .then(function (r) {
        D = { f: r[0] || {}, risk: {}, hs: (r[2] || {}).sheets || {}, rel: {}, trade: r[4] || {}, news: (r[5] || {}).cc || {}, pred: r[6] || {}, i3: {}, i2to3: {}, name2: {} };
        ((r[1] || {}).countries || []).forEach(function (c) { D.risk[c.iso] = c; D.name2[c.name.toLowerCase()] = c.iso; });
        Object.keys(D.hs).forEach(function (k) { D.name2[(D.hs[k].n || "").toLowerCase()] = k; });
        Object.keys(D.news).forEach(function (k) { D.name2[(D.news[k].n || "").toLowerCase()] = k; });
        Object.keys(r[7] || {}).forEach(function (k3) { D.i2to3[r[7][k3]] = k3; });
        var M = r[3] || {}, cols = M.cols || [];
        (M.rows || []).forEach(function (row) { var o = {}; cols.forEach(function (c, i) { o[c] = row[i]; }); D.rel[o.a + ">" + o.b] = o; });
        return D;
      });
    return DP;
  }
  function iso(name) { var n = name.toLowerCase().trim(); return ALIAS[n] || (D && D.name2[n]) || ""; }
  function esc(s) { return String(s == null ? "" : s).replace(/[&<>"]/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]; }); }
  function fmt(v, unit) {
    if (v == null || isNaN(v)) return '<span class="cmp-na">no data</span>';
    var a = Math.abs(v), s;
    if (unit === "US$" || unit === "people") s = a >= 1e12 ? (v / 1e12).toFixed(2) + " T" : a >= 1e9 ? (v / 1e9).toFixed(1) + " B" : a >= 1e6 ? (v / 1e6).toFixed(1) + " M" : a >= 1e3 ? (v / 1e3).toFixed(1) + " K" : v.toFixed(0);
    else s = a >= 100 ? v.toFixed(0) : a >= 10 ? v.toFixed(1) : v.toFixed(2);
    return (unit === "US$" ? "$" : "") + s;
  }
  /* ---------- panel ---------- */
  var P;
  function css() {
    var s = document.createElement("style"); s.id = "cmp-css";
    s.textContent = "path.ag-pick{stroke:#fff!important;stroke-width:2.2px!important;stroke-opacity:1!important;filter:drop-shadow(0 0 5px rgba(160,200,255,.95))}" +
      "#cmp{position:fixed;top:var(--an-h,64px);right:0;bottom:0;width:min(900px,100%);z-index:100002;background:#0b0c0f;border-left:1px solid rgba(255,255,255,.14);box-shadow:-24px 0 60px rgba(0,0,0,.6);color:#e9edf3;font:14px/1.45 var(--a-sans,system-ui,sans-serif);display:flex;flex-direction:column}" +
      "#cmp[hidden]{display:none}#cmp .hd{padding:18px 22px 0}#cmp .ey{font:700 11px var(--a-sans,system-ui);letter-spacing:.16em;text-transform:uppercase;color:var(--a-iris,#7AA7E0);margin:0 0 6px}" +
      "#cmp h2{margin:0 0 10px;font:800 26px/1.1 var(--a-sans,system-ui);letter-spacing:-.01em;text-transform:uppercase}#cmp .chips{display:flex;flex-wrap:wrap;gap:6px;margin:0 0 12px}" +
      "#cmp .chip{display:inline-flex;align-items:center;gap:6px;padding:5px 10px;border-radius:999px;border:1px solid rgba(255,255,255,.22);background:rgba(255,255,255,.04);font:600 12.5px var(--a-sans,system-ui)}#cmp .chip button{all:unset;cursor:pointer;opacity:.7}#cmp .chip button:hover{opacity:1}" +
      "#cmp .x{position:absolute;top:14px;right:16px;all:unset;cursor:pointer;font:600 12px var(--a-sans,system-ui);letter-spacing:.06em;text-transform:uppercase;padding:7px 12px;border:1px solid rgba(255,255,255,.25);border-radius:8px}" +
      "#cmp .tabs{display:flex;flex-wrap:wrap;gap:2px 22px;padding:0 22px;border-bottom:1px solid rgba(255,255,255,.11)}#cmp .tabs button{all:unset;cursor:pointer;padding:11px 0;border-bottom:2px solid transparent;font:600 12px var(--a-sans,system-ui);letter-spacing:.09em;text-transform:uppercase;color:#a9b0bb}#cmp .tabs button.on{color:#fff;border-bottom-color:var(--a-iris,#7AA7E0)}" +
      "#cmp .bd{flex:1;overflow:auto;padding:18px 22px 40px}#cmp table{width:100%;border-collapse:collapse}#cmp th,#cmp td{text-align:left;vertical-align:top;padding:8px 10px;border-top:1px solid rgba(255,255,255,.08)}#cmp th{font:600 12px var(--a-sans,system-ui);color:#a9b0bb;width:28%}#cmp thead th{border-top:0;color:#fff;font-size:13px}" +
      "#cmp .bar{height:4px;border-radius:2px;background:rgba(255,255,255,.08);margin-top:5px}#cmp .bar i{display:block;height:100%;border-radius:2px;background:var(--a-iris,#7AA7E0)}#cmp .cmp-na{color:#6c7380}#cmp .yr{color:#6c7380;font-size:11.5px;margin-left:4px}" +
      "#cmp h3{margin:22px 0 8px;font:700 13px var(--a-sans,system-ui);letter-spacing:.1em;text-transform:uppercase;color:#cfd5de}#cmp h3:first-child{margin-top:0}#cmp ul{margin:0;padding-left:18px}#cmp li{margin:3px 0}#cmp a{color:var(--a-link,#9FC0EA)}#cmp .m{color:#8d95a2;font-size:12.5px}" +
      "#cmp .pair{border:1px solid rgba(255,255,255,.1);border-radius:10px;padding:12px 14px;margin:0 0 10px;background:rgba(255,255,255,.02)}#cmp .pair b{font-weight:700}" +
      "#cmp-tip{position:absolute;left:14px;bottom:12px;z-index:5;font:12px var(--a-sans,system-ui);color:rgba(220,230,245,.75);background:rgba(5,7,11,.7);border:1px solid rgba(255,255,255,.12);padding:6px 10px;border-radius:8px;pointer-events:none}" +
      "@media(max-width:700px){#cmp th{width:36%}#cmp .hd{padding:14px 14px 0}#cmp .bd{padding:14px}#cmp .tabs{padding:0 14px}}";
    document.head.appendChild(s);
  }
  function panel() {
    if (P) return P;
    P = document.createElement("aside"); P.id = "cmp"; P.hidden = true; P.setAttribute("aria-label", "Country comparison");
    P.innerHTML = '<div class="hd"><p class="ey">Compare countries</p><h2 id="cmp-t"></h2><div class="chips" id="cmp-c"></div><button class="x" type="button" id="cmp-x">Close</button></div><div class="tabs" role="tablist" id="cmp-tabs"></div><div class="bd" id="cmp-b"></div>';
    document.body.appendChild(P);
    P.querySelector("#cmp-x").onclick = function () { clear(); };
    P.querySelector("#cmp-tabs").innerHTML = TABS.map(function (t) { return '<button type="button" role="tab" data-t="' + t[0] + '">' + t[1] + "</button>"; }).join("");
    P.querySelector("#cmp-tabs").onclick = function (e) { var b = e.target.closest("button[data-t]"); if (b) { TAB = b.dataset.t; draw(); } };
    P.querySelector("#cmp-c").onclick = function (e) { var b = e.target.closest("button[data-i]"); if (b) { SEL.splice(+b.dataset.i, 1); update(); } };
    return P;
  }
  function clear() { SEL = []; update(); }
  function update() {
    panel(); mark();
    if (SEL.length < 2) { P.hidden = true; if (SEL.length === 1) tip("Ctrl+click another country to compare with " + SEL[0].name); else tip(); return; }
    tip(); P.hidden = false; load().then(draw);
  }
  /* ---------- tab content ---------- */
  function wbv(code, cc) { var v = ((D.f.wb || {})[code] || {})[cc]; return v || null; }
  function metricRows(codes) {
    var h = "";
    codes.forEach(function (c) {
      var vals = SEL.map(function (s) { var v = wbv(c[0], s.iso); return v ? v[0] : null; }), mx = Math.max.apply(null, vals.map(function (v) { return v == null ? 0 : Math.abs(v); })) || 1;
      h += "<tr><th>" + esc(c[1]) + '<div class="m">' + esc(c[2]) + "</div></th>" + SEL.map(function (s, i) {
        var v = wbv(c[0], s.iso);
        return "<td>" + (v ? fmt(v[0], c[2]) + '<span class="yr">' + esc(v[1]) + '</span><div class="bar"><i style="width:' + Math.round(Math.abs(v[0]) / mx * 100) + '%"></i></div>' : fmt(null)) + "</td>";
      }).join("") + "</tr>";
    });
    return h;
  }
  function head() { return "<thead><tr><th></th>" + SEL.map(function (s) { return "<th>" + esc(s.name) + "</th>"; }).join("") + "</tr></thead>"; }
  function inds(tab) { return (D.f.ind || []).filter(function (x) { return x[3] === tab; }); }
  function wbNote() {
    var any = Object.keys(D.f.wb || {}).length;
    return any ? '<p class="m">World Bank Open Data, latest year available for each country' + (D.f.wb_stale ? " (last refresh failed; earlier figures shown)" : "") + ".</p>"
      : '<p class="m">World Bank figures arrive with the next hourly data run (country_facts.json has none yet).</p>';
  }
  function headlines(cc, cat, n) {
    var it = ((D.news[cc] || {}).it || []).filter(function (x) { return !cat || x[1] === cat; }).slice(0, n || 6);
    if (!it.length) return '<p class="m">No recent headlines' + (cat ? " in this category" : "") + ".</p>";
    return "<ul>" + it.map(function (x) { return '<li><a href="https://' + esc(String(x[4]).replace(/^https?:\/\//, "")) + '" target="_blank" rel="noopener">' + esc(x[3]) + '</a> <span class="m">' + esc(x[2]) + " · " + esc(x[0]) + "</span></li>"; }).join("") + "</ul>";
  }
  function perCountry(fn) { return SEL.map(function (s) { return "<h3>" + esc(s.name) + "</h3>" + fn(s); }).join(""); }
  function pairs(fn) { var h = ""; for (var i = 0; i < SEL.length; i++) for (var j = i + 1; j < SEL.length; j++) h += fn(SEL[i], SEL[j]); return h; }
  function relLine(a, b) {
    var r = D.rel[a.iso + ">" + b.iso];
    if (!r) return '<div class="m">' + esc(a.name) + " toward " + esc(b.name) + ": no recorded events in the last 30 days.</div>";
    var ch = r.prev_tone != null ? " (was " + Number(r.prev_tone).toFixed(1) + ")" : "";
    return "<div>" + esc(a.name) + " toward " + esc(b.name) + ": <b>" + r.events + "</b> events, tone <b>" + Number(r.tone).toFixed(1) + "</b>" + ch + ", " + Math.round(r.conflict_pct || 0) + "% conflict-type</div>";
  }
  function tradeLine(a, b) {
    var a3 = D.i2to3[a.iso], b3 = D.i2to3[b.iso], x = (D.trade.x || {})[a3];
    if (!x) return "";
    var p = (x.p || []).filter(function (q) { return q[0] === b3; })[0];
    return "<div>" + esc(a.name) + " goods exports to " + esc(b.name) + ": " + (p ? "<b>$" + p[1].toFixed(1) + " B</b> of $" + x.t.toFixed(0) + " B total" : "not among its top partners") + ' <span class="m">(' + esc(D.trade.y) + ")</span></div>";
  }
  function together(a, b) {
    var nb = b.name.toLowerCase(), na = a.name.toLowerCase();
    var it = ((D.news[a.iso] || {}).it || []).filter(function (x) { return String(x[3]).toLowerCase().indexOf(nb) > -1; })
      .concat(((D.news[b.iso] || {}).it || []).filter(function (x) { return String(x[3]).toLowerCase().indexOf(na) > -1; })).slice(0, 6);
    return it.length ? "<ul>" + it.map(function (x) { return '<li><a href="https://' + esc(String(x[4]).replace(/^https?:\/\//, "")) + '" target="_blank" rel="noopener">' + esc(x[3]) + '</a> <span class="m">' + esc(x[0]) + "</span></li>"; }).join("") + "</ul>" : '<p class="m">No recent headline names both.</p>';
  }
  function riskRow(label, key) {
    var vals = SEL.map(function (s) { var r = D.risk[s.iso]; return r ? r[key] : null; });
    return "<tr><th>" + label + "</th>" + SEL.map(function (s, i) { var r = D.risk[s.iso]; if (!r) return "<td>" + fmt(null) + "</td>"; var d = r["d_" + key]; return "<td><b>" + Number(r[key]).toFixed(1) + '</b> <span class="m">' + (d ? (d > 0 ? "+" : "") + Number(d).toFixed(1) + " today" : "") + '</span><div class="bar"><i style="width:' + Math.min(100, r[key]) + '%"></i></div></td>'; }).join("") + "</tr>";
  }
  var R = {
    overview: function () {
      var h = "<h3>Argos risk index</h3><table>" + head() + "<tbody>" + riskRow("Combined", "total") + riskRow("Cyber", "cyber") + riskRow("Physical", "physical") +
        "<tr><th>Hot sheet level</th>" + SEL.map(function (s) { var x = D.hs[s.iso]; return "<td>" + (x && x.level ? esc(x.level) : fmt(null)) + "</td>"; }).join("") + "</tr></tbody></table>";
      h += "<h3>How they relate</h3>" + pairs(function (a, b) { return '<div class="pair"><b>' + esc(a.name) + " and " + esc(b.name) + "</b>" + relLine(a, b) + relLine(b, a) + tradeLine(a, b) + tradeLine(b, a) + '<div class="m" style="margin-top:8px">Named together in the news</div>' + together(a, b) + "</div>"; });
      h += perCountry(function (s) { var x = D.hs[s.iso]; return x && x.go ? "<ul>" + x.go.slice(0, 5).map(function (g) { return "<li>" + esc(g) + "</li>"; }).join("") + "</ul>" : '<p class="m">No hot sheet.</p>'; });
      return h;
    },
    political: function () {
      var w = (D.f.wgi || []).map(function (g) { return [g[0], g[1], "score from -2.5 (weak) to +2.5 (strong)"]; });
      var h = "<h3>Governance (Worldwide Governance Indicators)</h3><table>" + head() + "<tbody>" + metricRows(w) + "</tbody></table>";
      h += "<h3>Military</h3><table>" + head() + "<tbody>" + metricRows(inds("political")) + "</tbody></table>" + wbNote();
      h += "<h3>Diplomatic tone between them (GDELT, 30 days)</h3>" + pairs(function (a, b) { return '<div class="pair">' + relLine(a, b) + relLine(b, a) + "</div>"; });
      h += "<h3>Political headlines</h3>" + perCountry(function (s) { return headlines(s.iso, "pol", 5); });
      return h;
    },
    economic: function () {
      var h = "<table>" + head() + "<tbody>" + metricRows(inds("economic")) + "</tbody></table>" + wbNote();
      h += "<h3>Trade between them (World Bank WITS goods exports)</h3>" + pairs(function (a, b) { return '<div class="pair">' + (tradeLine(a, b) || "") + (tradeLine(b, a) || "") + "</div>"; });
      h += "<h3>Top export partners</h3>" + perCountry(function (s) { var x = (D.trade.x || {})[D.i2to3[s.iso]]; return x ? "<p>Total $" + x.t.toFixed(0) + " B: " + x.p.slice(0, 6).map(function (p) { return esc(p[0]) + " $" + p[1].toFixed(0) + " B"; }).join(", ") + "</p>" : '<p class="m">Not in the trade dataset.</p>'; });
      h += "<h3>Economic headlines</h3>" + perCountry(function (s) { return headlines(s.iso, "eco", 4); });
      return h;
    },
    people: function () { return "<table>" + head() + "<tbody>" + metricRows(inds("people")) + "</tbody></table>" + wbNote(); },
    reserves: function () {
      var h = "<table>" + head() + "<tbody>" + metricRows(inds("reserves"));
      h += "<tr><th>Gold share of reserves<div class=\"m\">derived: total minus reserves excluding gold</div></th>" + SEL.map(function (s) { var t = wbv("FI.RES.TOTL.CD", s.iso), x = wbv("FI.RES.XGLD.CD", s.iso); return "<td>" + (t && x && t[0] > 0 ? Math.round((t[0] - x[0]) / t[0] * 100) + "%" : fmt(null)) + "</td>"; }).join("") + "</tr>";
      return h + "</tbody></table>" + wbNote();
    },
    crime: function () {
      var h = "<table>" + head() + "<tbody>" + metricRows(inds("crime")) +
        "<tr><th>EU Most Wanted linked</th>" + SEL.map(function (s) { return "<td>" + (((D.f.wanted || {})[s.iso] || []).length) + "</td>"; }).join("") + "</tr>" +
        "<tr><th>Sanctioned entities linked</th>" + SEL.map(function (s) { return "<td>" + (((D.f.sanctions || {})[s.iso] || []).length) + "</td>"; }).join("") + "</tr></tbody></table>" + wbNote();
      return h + "<h3>Crime headlines</h3>" + perCountry(function (s) { return headlines(s.iso, "crm", 6); });
    },
    wanted: function () {
      return perCountry(function (s) {
        var w = (D.f.wanted || {})[s.iso] || [], z = (D.f.sanctions || {})[s.iso] || [];
        return '<p class="m">EU Most Wanted (nationality or suspected in)</p>' + (w.length ? "<ul>" + w.map(function (x) { return "<li><b>" + esc(x[0]) + "</b> · " + esc(x[1]) + ' <span class="m">' + esc(x[2]) + "</span></li>"; }).join("") + "</ul>" : '<p class="m">None listed.</p>') +
          '<p class="m" style="margin-top:10px">UN and OFAC sanctioned entities tied to the country</p>' + (z.length ? "<ul>" + z.slice(0, 15).map(function (x) { return "<li>" + esc(x[0]) + ' <span class="m">' + esc(x[1]) + "</span></li>"; }).join("") + "</ul>" + (z.length > 15 ? '<p class="m">' + (z.length - 15) + " more.</p>" : "") : '<p class="m">None listed.</p>');
      }) + '<p class="m">Lists name people and entities as published by Europol and the UN and US Treasury. Inclusion is an allegation or designation, not a conviction.</p>';
    },
    cyber: function () {
      var h = "<table>" + head() + "<tbody>" + riskRow("Cyber risk", "cyber") +
        "<tr><th>Ransomware victims<div class=\"m\">recent leak-site claims, unverified</div></th>" + SEL.map(function (s) { var r = (D.f.ransomware || {})[s.iso]; return "<td>" + (r ? "<b>" + r.n + "</b><div class=\"m\">" + r.groups.map(function (g) { return esc(g[0]) + " " + g[1]; }).join(", ") + "</div>" : "0") + "</td>"; }).join("") + "</tr>" +
        "<tr><th>Threat groups with this reported origin<div class=\"m\">a report, not proof</div></th>" + SEL.map(function (s) { var a = (D.f.actors || {})[s.iso] || []; return "<td>" + (a.length ? "<b>" + a.length + "</b><div class=\"m\">" + a.slice(0, 12).map(esc).join(", ") + (a.length > 12 ? "…" : "") + "</div>" : "0") + "</td>"; }).join("") + "</tr></tbody></table>";
      return h + "<h3>Cyber headlines</h3>" + perCountry(function (s) { return headlines(s.iso, "cyb", 5); });
    },
    news: function () { return "<h3>Named together</h3>" + pairs(function (a, b) { return '<div class="pair"><b>' + esc(a.name) + " and " + esc(b.name) + "</b>" + together(a, b) + "</div>"; }) + perCountry(function (s) { return headlines(s.iso, null, 8); }); },
    predictions: function () {
      var names = SEL.map(function (s) { return s.name.toLowerCase(); }), h = "<table>" + head() + "<tbody><tr><th>Argos 7-day escalation outlook<div class=\"m\">model probability, see Data Lab for its track record</div></th>" +
        SEL.map(function (s) { var r = D.risk[s.iso]; return "<td>" + (r && r.p7 != null ? "<b>" + r.p7 + "%</b>" : fmt(null)) + "</td>"; }).join("") + "</tr></tbody></table>";
      var pm = (D.f.pm || []).filter(function (x) { var t = (x[0] + " " + x[1]).toLowerCase(); return names.some(function (n) { return t.indexOf(n) > -1; }); });
      h += "<h3>Prediction markets naming these countries</h3>" + (pm.length ? "<ul>" + pm.map(function (x) { return '<li><a href="' + esc(x[2]) + '" target="_blank" rel="noopener">' + esc(x[0]) + '</a> <span class="m">' + esc(x[1]) + "</span></li>"; }).join("") + "</ul>" : '<p class="m">None open right now.</p>');
      var op = ((D.pred || {}).open || []).filter(function (x) { var t = String(x.q).toLowerCase(); return names.some(function (n) { return t.indexOf(n) > -1; }); });
      h += "<h3>Argos forecasts naming these countries</h3>" + (op.length ? "<ul>" + op.map(function (x) { return "<li>" + esc(x.q) + " <b>" + Math.round(x.p * 100) + "%</b> " + '<span class="m">resolves ' + esc(x.resolves) + "</span></li>"; }).join("") + "</ul>" : '<p class="m">None open right now.</p>');
      return h;
    }
  };
  function draw() {
    if (!D || SEL.length < 2) return;
    P.querySelector("#cmp-t").textContent = SEL.map(function (s) { return s.name; }).join(" · ");
    P.querySelector("#cmp-c").innerHTML = SEL.map(function (s, i) { return '<span class="chip">' + esc(s.name) + ' <button type="button" data-i="' + i + '" aria-label="Remove ' + esc(s.name) + '">✕</button></span>'; }).join("") + '<span class="m" style="align-self:center">Ctrl+click more countries to add them</span>';
    [].forEach.call(P.querySelectorAll("#cmp-tabs button"), function (b) { b.classList.toggle("on", b.dataset.t === TAB); b.setAttribute("aria-selected", b.dataset.t === TAB); });
    var bd = P.querySelector("#cmp-b");
    try { bd.innerHTML = R[TAB](); } catch (e) { bd.innerHTML = '<p class="m">Could not build this view: ' + esc(e.message) + "</p>"; }
  }
  /* ---------- globe hooks ---------- */
  function svg() { var g = document.getElementById("gOcean"); return g && g.closest("svg"); }
  function countryAt(t) { var p = t && t.closest && t.closest("path"); if (!p || !svg() || !svg().contains(p)) return null; var ti = p.querySelector("title"); return ti ? ti.textContent.split(":")[0].trim() : null; }
  function mark() {
    var s = svg(); if (!s) return; var names = SEL.map(function (x) { return x.name; });
    [].forEach.call(s.querySelectorAll("path > title"), function (ti) { var n = ti.textContent.split(":")[0].trim(); ti.parentNode.classList.toggle("ag-pick", names.indexOf(n) > -1); });
  }
  var tipEl;
  function tip(msg) {
    var s = svg(), host = s && s.parentElement && s.parentElement.parentElement && s.parentElement.parentElement.parentElement; if (!host) return;
    if (!tipEl || !host.contains(tipEl)) { tipEl = document.createElement("div"); tipEl.id = "cmp-tip"; if (getComputedStyle(host).position === "static") host.style.position = "relative"; host.appendChild(tipEl); }
    tipEl.textContent = msg || "Ctrl+click two or more countries to compare them";
  }
  function block(e) { if ((e.ctrlKey || e.metaKey) && countryAt(e.target)) { e.preventDefault(); e.stopImmediatePropagation(); return true; } return false; }
  window.addEventListener("pointerdown", block, true);
  window.addEventListener("pointerup", block, true);
  window.addEventListener("mousedown", block, true);
  window.addEventListener("mouseup", block, true);
  window.addEventListener("click", function (e) {
    if (!(e.ctrlKey || e.metaKey)) return;
    var n = countryAt(e.target); if (!n) return;
    e.preventDefault(); e.stopImmediatePropagation();
    load().then(function () {
      var i = SEL.map(function (s) { return s.name; }).indexOf(n);
      if (i > -1) SEL.splice(i, 1); else SEL.push({ name: n, iso: iso(n) });
      update();
    });
  }, true);
  document.addEventListener("keydown", function (e) { if (e.key === "Escape" && SEL.length) clear(); });
  css(); setInterval(function () { if (SEL.length) mark(); if (svg() && !document.getElementById("cmp-tip")) tip(); }, 300);
  (function fromHash() {
    var m = location.hash.match(/(?:^#|&)cmp=([^&]+)/); if (!m) return;
    var names = decodeURIComponent(m[1]).split("|").map(function (x) { return x.trim(); }).filter(Boolean).slice(0, 6), n = 0;
    (function wait() { if (!svg()) { if (++n < 60) setTimeout(wait, 250); return; }
      load().then(function () { SEL = names.map(function (x) { var i = iso(x); return { name: x, iso: i }; }); update(); }); })();
  })();
  window.ArgosCompare = { add: function (n) { return load().then(function () { SEL.push({ name: n, iso: iso(n) }); update(); }); }, clear: clear, sel: function () { return SEL; } };
})();
