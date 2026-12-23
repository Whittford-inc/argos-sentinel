"use strict";
/* Argos Sentinel: Data Lab "Live labeled news". Reads the hourly label files that the public ARGOS-Data repo publishes under live/
   (gzip CSV, one row per article: URL, title, country, topic, relation, tone, entities, confidence) straight from GitHub in the browser.
   Nothing is sent anywhere. News metadata is from the GDELT Project (https://www.gdeltproject.org/), used with citation as its terms ask.
   Labels are machine-made and can be wrong. Standard browser APIs only (fetch, DecompressionStream). */
(function () {
  var REPO = "Whittford-inc/ARGOS-Data", RAW = "https://raw.githubusercontent.com/" + REPO + "/main/live/", API = "https://api.github.com/repos/" + REPO + "/contents/live";
  var $ = function (i) { return document.getElementById(i); };
  var H = function (s) { return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]; }); };
  var ROWS = [], FILT = [], SHOWN = 100, STAMPS = [], LOADED = "";
  var CONFC = { high: "var(--green)", medium: "var(--orange)", low: "var(--red)" };
  function csv(t) {  // RFC 4180 parser, returns array of arrays
    var out = [], row = [], f = "", q = false, i = 0, n = t.length, c;
    while (i < n) {
      c = t[i];
      if (q) { if (c === '"') { if (t[i + 1] === '"') { f += '"'; i++; } else q = false; } else f += c; }
      else if (c === '"') q = true;
      else if (c === ",") { row.push(f); f = ""; }
      else if (c === "\n") { row.push(f); out.push(row); row = []; f = ""; }
      else if (c !== "\r") f += c;
      i++;
    }
    if (f.length || row.length) { row.push(f); out.push(row); }
    return out;
  }
  function gunzip(buf) {
    if (typeof DecompressionStream === "undefined") return Promise.reject(new Error("This browser cannot unpack gzip files (needs a current Chrome, Edge, Firefox or Safari)."));
    return new Response(new Blob([buf]).stream().pipeThrough(new DecompressionStream("gzip"))).text();
  }
  function stamp(name) { return name.replace(/_part\d+\.csv\.gz$/, ""); }
  function listFiles() {
    return fetch(API, { headers: { Accept: "application/vnd.github+json" } }).then(function (r) { if (!r.ok) throw new Error("GitHub file list unavailable (HTTP " + r.status + "). It allows 60 requests an hour per address."); return r.json(); })
      .then(function (a) { return a.filter(function (x) { return /\.csv\.gz$/.test(x.name); }).map(function (x) { return x.name; }).sort(); });
  }
  function load(hours) {
    var st = $("lv-st"); st.textContent = "Listing files…";
    return listFiles().then(function (names) {
      var by = {}; names.forEach(function (n) { (by[stamp(n)] = by[stamp(n)] || []).push(n); });
      var stamps = Object.keys(by).sort(); STAMPS = stamps;
      var pick = stamps.slice(-Math.max(1, hours)), files = []; pick.forEach(function (s) { files = files.concat(by[s]); });
      var done = 0; st.textContent = "Downloading " + files.length + " file" + (files.length === 1 ? "" : "s") + "…";
      return Promise.all(files.map(function (n) {
        return fetch(RAW + encodeURIComponent(n)).then(function (r) { if (!r.ok) throw new Error(n + ": HTTP " + r.status); return r.arrayBuffer(); }).then(gunzip).then(function (t) { done++; st.textContent = "Read " + done + " of " + files.length + " files…"; return csv(t); });
      })).then(function (parts) {
        ROWS = buildRows(parts);
        LOADED = pick[0] + " to " + pick[pick.length - 1]; fillOpts(); apply();
      });
    });
  }
  function buildRows(parts) {
        var rows = [], seen = {};
        parts.forEach(function (p) {
          if (!p.length) return; var h = p[0], ix = {}; h.forEach(function (k, i) { ix[k] = i; });
          var g = function (r, k) { return ix[k] == null ? "" : r[ix[k]] || ""; };
          for (var i = 1; i < p.length; i++) {
            var r = p[i], u = g(r, "url"); if (!/^https?:\/\//i.test(u) || seen[u]) continue; seen[u] = 1;
            rows.push({ u: u, t: g(r, "title"), d: g(r, "published_utc"), dom: g(r, "source_domain"), cc: g(r, "country_code"), reg: g(r, "region"), cn: g(r, "country_name"), top: g(r, "topic"), sub: g(r, "subtype"), rel: g(r, "relation"), tone: parseInt(g(r, "tone"), 10), ent: g(r, "entities"), conf: g(r, "conf"), ac: g(r, "actor_country"), tc: g(r, "target_country") });
          }
        });
        rows.sort(function (a, b) { return a.d < b.d ? 1 : a.d > b.d ? -1 : 0; });
    return rows;
  }
  function fetchRows(hours) {
    return listFiles().then(function (names) {
      var by = {}; names.forEach(function (n) { (by[stamp(n)] = by[stamp(n)] || []).push(n); });
      var pick = Object.keys(by).sort().slice(-Math.max(1, hours)), files = []; pick.forEach(function (k) { files = files.concat(by[k]); });
      return Promise.all(files.map(function (n) { return fetch(RAW + encodeURIComponent(n)).then(function (r) { if (!r.ok) throw new Error(n + ": HTTP " + r.status); return r.arrayBuffer(); }).then(gunzip).then(csv); }));
    }).then(buildRows);
  }
  function inDay(n, d) { var m = /^(\d{4}-\d{2}-\d{2})_\d{4}ET_to_(\d{4}-\d{2}-\d{2})_/.exec(n); return m ? (m[1] <= d && d <= m[2]) : n.slice(0, 10) === d; }
  function fetchDay(d) {
    return listFiles().then(function (names) {
      var files = names.filter(function (n) { return inDay(n, d); });
      if (!files.length) return [];
      return Promise.all(files.map(function (n) { return fetch(RAW + encodeURIComponent(n)).then(function (r) { if (!r.ok) throw new Error(n + ": HTTP " + r.status); return r.arrayBuffer(); }).then(gunzip).then(csv); })).then(buildRows);
    });
  }
  window.ArgosLive = { fetchRows: fetchRows, fetchDay: fetchDay };
  function opts(sel, vals, any) { var cur = sel.value; sel.innerHTML = '<option value="">' + any + "</option>" + vals.map(function (v) { return '<option value="' + H(v[0]) + '">' + H(v[1]) + "</option>"; }).join(""); sel.value = cur; }
  function fillOpts() {
    var tc = {}, cc = {}; ROWS.forEach(function (r) { if (r.top) tc[r.top] = (tc[r.top] || 0) + 1; if (r.cc) cc[r.cc] = [r.cn || r.cc, (cc[r.cc] ? cc[r.cc][1] : 0) + 1]; });
    opts($("lv-t"), Object.keys(tc).sort(function (a, b) { return tc[b] - tc[a]; }).map(function (k) { return [k, k.replace(/_/g, " ") + " (" + tc[k] + ")"]; }), "All topics");
    opts($("lv-c"), Object.keys(cc).sort(function (a, b) { return cc[b][1] - cc[a][1]; }).slice(0, 120).map(function (k) { return [k, cc[k][0] + " (" + cc[k][1] + ")"]; }), "All countries");
  }
  function apply() {
    var t = $("lv-t").value, c = $("lv-c").value, tn = $("lv-tone").value, cf = $("lv-conf").value, q = $("lv-q").value.trim().toLowerCase();
    FILT = ROWS.filter(function (r) {
      if (t && r.top !== t) return false; if (c && r.cc !== c) return false;
      if (tn === "neg" && !(r.tone <= -1)) return false; if (tn === "neu" && r.tone !== 0) return false; if (tn === "pos" && !(r.tone >= 1)) return false;
      if (cf && r.conf !== cf) return false;
      if (q && (r.t + " " + r.dom + " " + r.ent + " " + r.sub).toLowerCase().indexOf(q) < 0) return false; return true;
    });
    SHOWN = 100; draw();
  }
  function draw() {
    $("lv-st").textContent = FILT.length.toLocaleString() + " of " + ROWS.length.toLocaleString() + " articles (files " + LOADED + " ET)";
    var tb = FILT.slice(0, SHOWN).map(function (r) {
      var tone = isNaN(r.tone) ? "" : r.tone < 0 ? "neg" : r.tone > 0 ? "pos" : "neutral";
      return "<tr><td style=\"white-space:nowrap\">" + H(r.d.slice(5, 16).replace("T", " ")) + "</td><td><a href=\"" + H(r.u) + "\" target=\"_blank\" rel=\"noopener noreferrer\">" + H(r.t || r.u) + "</a><br><span class=\"m\">" + H(r.dom) + "</span></td><td>" + H(r.cn || r.cc) + "</td><td>" + H((r.top || "").replace(/_/g, " ")) + (r.sub ? "<br><span class=\"m\">" + H(r.sub) + "</span>" : "") + "</td><td>" + H(tone) + (r.rel ? "<br><span class=\"m\">" + H(r.rel) + "</span>" : "") + "</td><td><span style=\"color:" + (CONFC[r.conf] || "inherit") + "\">" + H(r.conf) + "</span></td><td class=\"m\">" + H(r.ent) + "</td></tr>";
    }).join("");
    $("lv-tb").innerHTML = FILT.length ? "<table style=\"width:100%\"><tr><th>UTC</th><th>Article</th><th>Country</th><th>Topic</th><th>Tone</th><th>Conf.</th><th>Entities</th></tr>" + tb + "</table>" : "<p class=\"m\" style=\"padding:8px 16px\">No articles match.</p>";
    $("lv-more").style.display = FILT.length > SHOWN ? "" : "none";
  }
  function exp() {
    var h = ["published_utc", "title", "url", "domain", "country", "topic", "subtype", "relation", "tone", "confidence", "entities"], q = function (s) { s = String(s == null ? "" : s); return /[",\n\r]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s; };
    var lines = [h.join(",")].concat(FILT.map(function (r) { return [r.d, r.t, r.u, r.dom, r.cn || r.cc, r.top, r.sub, r.rel, r.tone, r.conf, r.ent].map(q).join(","); }));
    var a = document.createElement("a"); a.href = URL.createObjectURL(new Blob([lines.join("\n")], { type: "text/csv" })); a.download = "argos_live_labeled_news.csv"; document.body.appendChild(a); a.click(); a.remove();
  }
  function go() { $("lv-go").disabled = true; load(parseInt($("lv-h").value, 10)).catch(function (e) { $("lv-st").textContent = "Could not load: " + e.message + " Files are listed at github.com/" + REPO + "/tree/main/live"; }).then(function () { $("lv-go").disabled = false; }); }
  function mount() {
    if (window.ARGOS_LIVE_NOPANEL) return true;
    var old = $("s-finds"), nw = !old && $("more"); if ((!old && !nw) || $("s-live")) return false;
    var d = document.createElement("div");
    d.innerHTML = '<h2 class="sec" id="s-live" style="margin:24px 0 4px">Live labeled articles</h2><p class="m">Articles with their URLs and machine labels (topic, tone, relation, entities), read in your browser from the hourly files of the public ARGOS-Data repository. Labels can be wrong. News metadata: <a href="https://www.gdeltproject.org/" target="_blank" rel="noopener noreferrer">GDELT Project</a>.</p>' +
      '<div class="card" id="lv-card"><div class="ctl bar2"><select id="lv-h"><option value="1">Last hour</option><option value="3" selected>Last 3 hours</option><option value="6">Last 6 hours</option><option value="12">Last 12 hours</option><option value="24">Last 24 hours</option></select> <button id="lv-go" class="btn">Load</button> <select id="lv-t"></select> <select id="lv-c"></select> <select id="lv-tone"><option value="">Any tone</option><option value="neg">Negative</option><option value="neu">Neutral</option><option value="pos">Positive</option></select> <select id="lv-conf"><option value="">Any confidence</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option></select> <input id="lv-q" type="search" placeholder="Search title, domain, entity"> <button id="lv-x" class="btn">Export CSV</button></div>' +
      '<p class="m" id="lv-st" style="padding:0 16px">Not loaded yet.</p><div id="lv-tb" style="overflow:auto"></div><p style="padding:6px 16px"><button id="lv-more" class="btn" style="display:none">Show more</button></p></div>';
    if (old) old.parentNode.insertBefore(d, old); else nw.parentNode.insertBefore(d, nw.nextSibling);
    var nav = document.querySelector(".sx-jump"); if (nav) { var a = document.createElement("a"); a.href = "#s-live"; a.textContent = "Live news"; nav.insertBefore(a, nav.children[1] || null); }
    $("lv-go").onclick = go; $("lv-x").onclick = exp; $("lv-more").onclick = function () { SHOWN += 200; draw(); };
    ["lv-t", "lv-c", "lv-tone", "lv-conf"].forEach(function (i) { $(i).onchange = apply; }); var tm; $("lv-q").oninput = function () { clearTimeout(tm); tm = setTimeout(apply, 200); };
    return true;
  }
  var tries = 0; (function wait() { if (mount()) return; if (++tries < 80) setTimeout(wait, 250); })();
})();
