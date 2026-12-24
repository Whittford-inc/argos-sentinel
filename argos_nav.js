/* Argos Sentinel: one shared main menu for every page (hover dropdowns, keyboard, touch, quick jump).
   Edit the GROUPS list below and every page follows. Static pages get a #anav placeholder from nav.py;
   the map and by-country pages are compiled bundles, so this script also injects itself into their header.
   No network use except reading alerts.json (same folder) for the Alerts badge. */
(function () {
  if (window.__argosNav) return;
  window.__argosNav = 1;
  /* News merge: five pages now live as tabs inside news.html (iframes with ?embed=1); labeled and legal are News category chips. */
  try {
    var _emb = self !== top || /[?&]embed=1/.test(location.search);
    if (_emb) {
      var _st = document.createElement("style");
      _st.textContent = "header,body>.hd,.anav,#anav,.subnav,.tkw{display:none!important}body{padding-top:0!important}";
      (document.head || document.documentElement).appendChild(_st);
      document.documentElement.classList.add("emb");
      /* inside a hub tab the hub header already names the page: drop the page's own big title (keep its intro line) */
      var _hs = document.createElement("style");
      _hs.textContent = "html.emb .pro-hero{padding:0!important;margin:0 0 14px!important;border:0!important;background:none!important;border-radius:0!important}html.emb .pro-hero::before,html.emb .pro-eyebrow,html.emb .pro-hero h1{display:none!important}html.emb main h1.emb-dup{display:none!important}";
      (document.head || document.documentElement).appendChild(_hs);
      var _hid = function () { var m = document.querySelector("main"), h = m && m.querySelector("h1"); if (h && !h.closest(".pro-hero")) h.classList.add("emb-dup"); };
      if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", _hid); else _hid();
      try { var _l = document.createElement("script"); _l.src = "datalab_link.js"; _l.defer = true; (document.head || document.documentElement).appendChild(_l); } catch (e) {}
      /* width, aligned numbers, watchlist marks and other shared touches also apply inside hub tabs */
      try { ["argos_hero.js", "argos_ux.js"].forEach(function (f) { var x = document.createElement("script"); x.src = f; (document.head || document.documentElement).appendChild(x); }); } catch (e) {}
      return;
    }
    var _cm = /cyber\.html$/.test(location.pathname) && location.hash.match(/v=(lookup|analyze|honeypot)/);
    if (_cm) { location.replace(_cm[1] === "honeypot" ? "honeypot.html" : "investigate.html" + (_cm[1] === "analyze" ? "#t=file" : "")); return; }
    var _pg = (location.pathname.match(/([^\/]+)\.html$/) || [])[1];
    var _map = { "country-news": "news.html#v=country", "regional": "news.html#v=regional", "cities": "news.html#v=regional", "science": "news.html#v=science", "cyber-tags": "news.html#v=cyber", "labeled": "news.html?cat=Labeled", "legal": "news.html?cat=Legal", "status": "system.html#v=status", "coverage": "system.html#v=status&h=coverage", "feeds": "system.html#v=status&h=sources", "datasets": "system.html#v=status&h=sources", "report": "system.html#v=about", "about": "system.html#v=about", "brief": "today.html#v=brief", "whatsnew": "today.html#v=brief", "alerts": "today.html#v=alerts", "conflicts": "world.html#v=conflicts", "markets": "world.html#v=markets", "hotsheet": "world.html#v=hotsheet", "country-risk": "world.html#v=hotsheet", "relations": "world.html#v=relations", "vulns": "cyber.html#v=vulns", "ransomware": "cyber.html#v=ransomware", "lookup": "investigate.html", "actors": "cyber.html#v=actors", "shipping": "globe.html", "grid": "globe.html", "cameras": "globe.html", "traffic-cams": "globe.html", "blog": "stories.html#av=2", "dossier": "investigate.html#t=dos", "candidates": "stories.html#av=1", "graph": "datalab.html#t=graph", "export": "actors.html#export", "analyze": "investigate.html#t=file", "research": "stories.html" };
    if (_pg && _map[_pg]) {
      var _h = location.hash ? location.hash.slice(1) : "";
      var _sq = location.search.replace(/^\?/, "").replace(/(^|&)embed=1/, "");
      location.replace(_map[_pg] + (_h && _map[_pg].indexOf("#v=") > -1 ? "&h=" + encodeURIComponent(_h) : "") + (_sq && _map[_pg].indexOf("#v=") > -1 ? "&s=" + encodeURIComponent(_sq) : ""));
      return;
    }
  } catch (e) {}
  try { if (!window.__argosHero) { var _hz = document.createElement("script"); _hz.src = "argos_hero.js"; (document.head || document.documentElement).appendChild(_hz); } } catch (e) {}
  try { if (!window.__argosUX) { var _ux = document.createElement("script"); _ux.src = "argos_ux.js"; (document.head || document.documentElement).appendChild(_ux); } } catch (e) {}
  /* Explore-in-Data-Lab button (selection or Alt+click) */
  try { if (!window.__argosSnd2 && !/pulse\.html$/i.test(location.pathname)) { var _q = document.createElement("script"); _q.src = "argos_sounds.js"; _q.defer = true; (document.head || document.documentElement).appendChild(_q); } } catch (e) {}
  try { var _s = document.createElement("script"); _s.src = "datalab_link.js"; _s.defer = true; (document.head || document.documentElement).appendChild(_s); } catch (e) {}

  /* [href, label, one-line description, extra search words] */
  var IC = {
    alerts: '<svg class="an-ico" width="18" height="18" viewBox="0 0 20 20" aria-hidden="true"><path d="M5 8.5a5 5 0 0 1 10 0c0 3.6 1.6 4.6 1.6 5.5H3.4c0-.9 1.6-1.9 1.6-5.5Z" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"/><path d="M8.2 16.6a2 2 0 0 0 3.6 0" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/></svg>',
    system: '<svg class="an-ico" width="18" height="18" viewBox="0 0 20 20" aria-hidden="true"><path d="M3 6h9M16 6h1M3 14h1M8 14h9" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/><circle cx="14" cy="6" r="2" fill="none" stroke="currentColor" stroke-width="1.7"/><circle cx="6" cy="14" r="2" fill="none" stroke="currentColor" stroke-width="1.7"/></svg>'
  };
  var GROUPS = [
    { label: "Pulse", href: "pulse.html", kw: "home start pulse landing situation room wall display" },
    { label: "Map", href: "globe.html", kw: "globe map satellites flights infrastructure ships shipping power grid plants cameras traffic bases cables nuclear" },
    { label: "News", items: [
      ["", "Today"],
      ["today.html#v=brief", "Daily brief", "One-page executive summary to read or print", "executive summary print"],
      ["news.html", "All news", "One scored feed for every category, including legal and machine-labeled articles", "headlines feed legal regulatory labeled tags tone topic"],
      ["", "Cyber"],
      ["stories.html", "Threat stories", "Sourced write-ups, unwritten candidates and long-form posts", "reports analysis stories"],
      ["cyber.html#v=vulns", "Exploited vulnerabilities", "CISA KEV with exploit-likelihood scores", "cve kev epss ransomware"],
      ["cyber.html#v=ransomware", "Ransomware", "Claims by group, country and sector; SEC 8-K filings", "leak site groups victims 8-K"],
      ["cyber.html#v=actors", "Threat actors", "Groups, aliases, software and techniques", "mitre attack apt"],
      ["", "World"],
      ["world.html#v=hotsheet", "Countries", "Hot sheet and risk ranking for any country", "countries conflicts war strikes drones acled hot sheets country risk score forecast relations sentiment tone diplomacy markets stocks economy stress trade exports"],
      ["world.html#v=conflicts", "Conflicts", "Wars, strikes and unrest by country", "war strikes drones acled conflict"],
      ["world.html#v=relations", "Relations", "How countries treat each other, pair by pair", "diplomacy relations tone sentiment pairs"],
      ["world.html#v=markets", "Markets", "Volatility, credit, rates, FX and commodities", "markets stocks economy oil vix"]
    ], kw: "cyber vulnerabilities ransomware actors world countries conflicts markets" },
    { label: "Research", items: [
      ["investigate.html", "Investigate", "Look up an indicator, or drop in a file or script to analyze it", "ioc ip domain cve search threat malware analyze analyse file hash script powershell macro pdf pe elf static triage sandbox lookup"],
      ["hunt.html", "Hunt", "Check your own logs for an attack, before the evidence expires", "hunt hunting logs evtx sigma splunk kql siem windows event log soc analyst coldtrail retention breach replay offmap beacon password spray"],
      ["datalab.html", "Data Lab", "Search everything, trends, shifts, overlays and forecasts", "trends shifts overlays forecast predict correlation analysis statistics search"],
      ["honeypot.html", "Honeypot", "What our own sensor captures: attackers, AI agents, malware", "honeypot sensor trap attackers ai agents malware canary own data"]
    ], kw: "dossier threat topic actor profile rundown context honeypot sensor" },
    { label: "Alerts", href: "today.html#v=alerts", badge: 1, icon: "alerts", kw: "surge burst watchlist notify" },
    { label: "System", icon: "system", items: [
      ["system.html#v=status", "Data health", "Last run, self-test, every source scored and what was covered", "health run status sources feeds scorecard coverage ledger freshness datasets"],
      ["news.html#data", "Download data", "CSV or JSON of any view", "export csv json"],
      ["system.html#v=about", "About and feedback", "What it is, credits, licenses, and how to report a problem", "credits license help"]
    ] }
  ];

  var CSS = '' +
    '.anav{display:flex;align-items:center;gap:2px;margin-left:auto;position:relative;font:500 15px/1.2 var(--font,-apple-system,BlinkMacSystemFont,"Segoe UI",system-ui,sans-serif);-webkit-font-smoothing:antialiased}' +
    '.anav *{box-sizing:border-box}' +
    '.anav .an-ml{display:flex;align-items:center;gap:2px}' +
    '.anav .an-t{appearance:none;-webkit-appearance:none;background:none;border:0;margin:0;color:var(--label2,#a1a1a6);font:inherit;padding:8px 12px;min-height:36px;border-radius:999px;display:inline-flex;align-items:center;gap:6px;white-space:nowrap;cursor:pointer;text-decoration:none;transition:background .2s,color .2s}' +
    '.anav .an-t:hover,.anav .an-g.an-open>.an-t,.anav .an-t:focus-visible{color:var(--label,#f5f5f7);background:var(--fill,rgba(120,120,128,.2))}' +
    '.anav .an-t:focus-visible,.anav .an-i:focus-visible,.anav .an-qs:focus-visible{outline:2px solid var(--tint,#0A84FF);outline-offset:1px}' +
    '.anav .an-t[aria-current],.anav .an-g.an-cur>.an-t{color:var(--label,#f5f5f7);background:var(--fill2,rgba(120,120,128,.3))}' +
    '.anav .an-car{width:6px;height:6px;border-right:1.6px solid currentColor;border-bottom:1.6px solid currentColor;transform:rotate(45deg) translate(-1px,-1px);opacity:.6;transition:transform .2s}' +
    '.anav .an-g.an-open>.an-t .an-car{transform:rotate(-135deg) translate(-1px,-1px)}' +
    '.anav .an-g{position:relative}' +
    '.anav .an-sh{padding:10px 12px 4px;font:700 12px var(--font,system-ui);letter-spacing:.1em;text-transform:uppercase;color:var(--a-iris,#7AA7E0)}.an-sh:first-child{padding-top:4px}.an-m{max-height:calc(100vh - 90px);overflow-y:auto;}.an-m{position:absolute;top:calc(100% + 6px);left:0;min-width:288px;padding:6px;border-radius:16px;background:var(--card,#1c1c1e);border:.5px solid var(--sep,rgba(255,255,255,.14));box-shadow:0 14px 44px rgba(0,0,0,.38);display:none;z-index:60}' +
    '.anav .an-m::before{content:"";position:absolute;left:0;right:0;top:-8px;height:8px}' +
    '.anav .an-g.an-open>.an-m{display:block;animation:anavIn .16s ease}' +
    '@keyframes anavIn{from{opacity:0;transform:translateY(-4px)}to{opacity:1;transform:none}}' +
    '.anav .an-g.an-fl>.an-m{left:auto;right:0}' +
    '.anav .an-i{display:block;padding:9px 12px;border-radius:11px;color:var(--label,#f5f5f7);text-decoration:none;line-height:1.25}' +
    '.anav .an-i .an-ti{display:block;font-weight:600;font-size:14.5px;letter-spacing:0;text-transform:none}' +
    '.anav .an-i .an-ds{display:block;margin-top:2px;font-size:12.5px;font-weight:400;color:var(--label2,#a1a1a6)}' +
    '.anav .an-i:hover,.anav .an-i:focus{background:var(--fill,rgba(120,120,128,.2));outline:none}' +
    '.anav .an-i[aria-current]{background:var(--fill2,rgba(120,120,128,.3))}' +
    '.anav .an-i[aria-current] .an-ti::after{content:"";display:inline-block;width:6px;height:6px;margin-left:8px;border-radius:50%;background:var(--tint,#0A84FF);vertical-align:middle}' +
    '.anav .an-bd{min-width:18px;height:18px;padding:0 5px;border-radius:9px;background:#FF9F0A;color:#000;font:700 12px/18px var(--font,system-ui,sans-serif);text-align:center}' +
    '.anav .an-bd.an-hi{background:#C62828;color:#fff}' +
    '.anav .an-qs{appearance:none;background:none;border:0;color:var(--label2,#a1a1a6);width:36px;height:36px;border-radius:50%;cursor:pointer;display:inline-flex;align-items:center;justify-content:center;margin-left:2px}' +
    '.anav .an-qs:hover{color:var(--label,#f5f5f7);background:var(--fill,rgba(120,120,128,.2))}' +
    '.anav .an-mb{display:none}' +
    '.anav-q{position:fixed;inset:0;z-index:2147483600;background:rgba(0,0,0,.45);-webkit-backdrop-filter:blur(6px);backdrop-filter:blur(6px);display:none;align-items:flex-start;justify-content:center;padding-top:12vh;font:15px/1.3 var(--font,-apple-system,BlinkMacSystemFont,"Segoe UI",system-ui,sans-serif)}' +
    '.anav-q.on{display:flex}' +
    '.anav-q .bx{width:min(560px,92vw);background:var(--card,#1c1c1e);color:var(--label,#f5f5f7);border:.5px solid var(--sep,rgba(255,255,255,.14));border-radius:18px;box-shadow:0 24px 70px rgba(0,0,0,.5);overflow:hidden}' +
    '.anav-q input{width:100%;border:0;border-bottom:.5px solid var(--sep,rgba(255,255,255,.14));background:transparent;color:inherit;font:inherit;font-size:17px;padding:16px 18px;outline:none}' +
    '.anav-q ul{list-style:none;margin:0;padding:6px;max-height:50vh;overflow:auto}' +
    '.anav-q li a{display:flex;justify-content:space-between;gap:12px;padding:10px 12px;border-radius:11px;color:inherit;text-decoration:none}' +
    '.anav-q li a small{color:var(--label2,#a1a1a6);font-size:12.5px;white-space:nowrap}' +
    '.anav-q li a.on{background:var(--fill2,rgba(120,120,128,.3))}' +
    '.anav-q .ft{padding:8px 16px;border-top:.5px solid var(--sep,rgba(255,255,255,.14));font-size:12px;color:var(--label2,#a1a1a6)}' +
    '@media (max-width:1120px){.anav .an-t{padding:8px 9px;font-size:14px}}' +
    '@media (max-width:980px){' +
      '.anav .an-mb{display:inline-flex;align-items:center;gap:6px;appearance:none;background:var(--fill,rgba(120,120,128,.2));border:0;color:var(--label,#f5f5f7);font:inherit;padding:8px 14px;border-radius:999px;min-height:36px;cursor:pointer}' +
      '.anav{position:static}.anav .an-ml{display:none;position:absolute;left:0;right:0;top:100%;max-height:calc(100vh - 64px);border-bottom:.5px solid var(--sep,rgba(255,255,255,.14));flex-direction:column;align-items:stretch;gap:2px;padding:12px 16px 40px;overflow:auto;background:var(--card,#1c1c1e);z-index:70}' +
      '.anav.an-mo .an-ml{display:flex}' +
      '.anav .an-ml>.an-t{font-size:17px;padding:12px 14px;border-radius:12px}' +
      '.anav .an-g>.an-t{pointer-events:none;font-size:12px;letter-spacing:.08em;text-transform:uppercase;color:var(--label2,#a1a1a6);background:none!important;padding:16px 14px 4px;min-height:0}' +
      '.anav .an-car{display:none}' +
      '.anav .an-m{display:block;position:static;min-width:0;box-shadow:none;border:0;background:none;padding:0}' +
      '.anav .an-m::before{display:none}' +
      '.anav .an-i{padding:11px 14px}' +
    '}' +
    '@media (prefers-reduced-motion:reduce){.anav *{transition:none!important}}';

  function el(tag, cls, html) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (html != null) e.innerHTML = html;
    return e;
  }
  function esc(s) { return String(s).replace(/[&<>"]/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]; }); }
  function fileOf(h) { return (h.split("#")[0].split("?")[0]) || "index.html"; }
  function here() {
    var f = location.pathname.split("/").pop();
    return f || "index.html";
  }

  function build() {
    var root = el("div", "anav");
    root.id = "anav";
    root.setAttribute("role", "navigation");
    root.setAttribute("aria-label", "Main");
    var mb = el("button", "an-mb", '<svg width="16" height="16" viewBox="0 0 16 16" aria-hidden="true"><path d="M2 4h12M2 8h12M2 12h12" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/></svg>Menu');
    mb.type = "button";
    mb.setAttribute("aria-expanded", "false");
    mb.setAttribute("aria-controls", "anav-list");
    var list = el("div", "an-ml");
    list.id = "anav-list";
    GROUPS.forEach(function (g, gi) {
      if (g.href) {
        var a = el("a", "an-t" + (g.icon ? " an-ic" : ""), g.icon ? IC[g.icon] + '<span class="an-lb">' + esc(g.label) + "</span>" : esc(g.label));
        if (g.icon) a.title = g.label;
        a.href = g.href;
        a.setAttribute("data-href", g.href);
        if (g.badge) a.setAttribute("data-badge", "1");
        list.appendChild(a);
        return;
      }
      var box = el("div", "an-g");
      box.setAttribute("data-g", gi);
      var b = el("button", "an-t" + (g.icon ? " an-ic" : ""), (g.icon ? IC[g.icon] + '<span class="an-lb">' + esc(g.label) + "</span>" : esc(g.label)) + '<i class="an-car" aria-hidden="true"></i>');
      if (g.icon) { b.title = g.label; box.className += " an-fl"; }
      b.type = "button";
      b.setAttribute("aria-haspopup", "menu");
      b.setAttribute("aria-expanded", "false");
      var m = el("div", "an-m");
      m.setAttribute("role", "menu");
      m.setAttribute("aria-label", g.label);
      g.items.forEach(function (it) {
        if (!it[0]) { var hh = el("div", "an-sh", esc(it[1])); hh.setAttribute("role", "presentation"); m.appendChild(hh); return; }
        var a = el("a", "an-i", '<span class="an-ti">' + esc(it[1]) + '</span><span class="an-ds">' + esc(it[2]) + "</span>");
        a.href = it[0];
        a.setAttribute("role", "menuitem");
        a.setAttribute("data-href", it[0]);
        m.appendChild(a);
      });
      box.appendChild(b);
      box.appendChild(m);
      list.appendChild(box);
    });
    var qs = el("div", "an-sx", '<svg class="an-sxi" width="16" height="16" viewBox="0 0 20 20" aria-hidden="true"><circle cx="9" cy="9" r="6" fill="none" stroke="currentColor" stroke-width="1.8"/><path d="M13.5 13.5L18 18" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/></svg><input type="search" placeholder="Search stories, IOCs, actors, CVEs" aria-label="Search Argos (press / or Ctrl+K)" autocomplete="off" spellcheck="false" role="combobox" aria-expanded="false" aria-controls="an-sxd" aria-autocomplete="list"><kbd>/</kbd><div class="an-sxd" id="an-sxd" role="listbox" hidden></div>');
    root.appendChild(mb);
    root.appendChild(list);
    root.appendChild(qs);
    wire(root, mb, qs);
    mark(root);
    badge(root);
    return root;
  }

  /* highlight the current page and its group */
  function mark(root) {
    var f = here(), h = location.hash;
    var links = [].slice.call(root.querySelectorAll("a[data-href]"));
    var exactHash = links.some(function (a) { var d = a.getAttribute("data-href"); return d.indexOf("#") > -1 && fileOf(d) === f && d.slice(d.indexOf("#")) === h; });
    links.forEach(function (a) {
      var d = a.getAttribute("data-href"), ok = false;
      if (fileOf(d) === f) {
        if (d.indexOf("#") > -1) ok = d.slice(d.indexOf("#")) === h;
        else ok = !exactHash;
      }
      if (ok) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
    });
    [].forEach.call(root.querySelectorAll(".an-g"), function (g) {
      g.classList.toggle("an-cur", !!g.querySelector("a[aria-current]"));
    });
  }

  function badge(root) {
    var a = root.querySelector("a[data-badge]");
    if (!a || !window.fetch) return;
    fetch("alerts.json", { cache: "no-store" }).then(function (r) { return r.ok ? r.json() : null; }).then(function (j) {
      if (!j || !j.alerts || !j.alerts.length) return;
      var rd = {}; try { JSON.parse(localStorage.getItem("alert_read") || "[]").forEach(function (i) { rd[i] = 1; }); } catch (e) {}
      var mu = {}; try { mu = JSON.parse(localStorage.getItem("alert_mute") || "{}"); } catch (e) {}
      var un = j.alerts.filter(function (x) { return !rd[x.id] && !(mu[x.id] > Date.now()); });
      if (!un.length) return;
      var hi = un.some(function (x) { return x.level === "high"; });
      var s = el("span", "an-bd" + (hi ? " an-hi" : ""), un.length > 99 ? "99+" : String(un.length));
      s.setAttribute("aria-label", un.length + " unread alerts");
      a.appendChild(s);
    }).catch(function () {});
    try {
      if (localStorage.getItem("argos.dl.watch")) {
        var ws = document.createElement("script"); ws.src = "argos_watch.js";
        ws.onload = function () { setTimeout(function () {
          window.argosWatchHits().then(function (H) {
            var n = H.reduce(function (t, x) { return t + x.n; }, 0); if (!n) return;
            var b = a.querySelector(".an-bd"), cur = b ? parseInt(b.textContent, 10) || 0 : 0;
            if (!b) { b = el("span", "an-bd", ""); a.appendChild(b); }
            b.textContent = String(Math.min(99, cur + n)); b.setAttribute("aria-label", (cur + n) + " unread alerts and watched-search hits");
          }); }, 1200);
        };
        document.head.appendChild(ws);
      }
    } catch (e) {}
  }

  function wire(root, mb, qs) {
    var hoverOK = window.matchMedia && matchMedia("(hover:hover)").matches;
    var timers = {};
    function groups() { return [].slice.call(root.querySelectorAll(".an-g")); }
    function close(g, noFocus) {
      g.classList.remove("an-open");
      g.firstChild.setAttribute("aria-expanded", "false");
    }
    function closeAll(except) { groups().forEach(function (g) { if (g !== except) close(g); }); }
    function phone() { return window.matchMedia && matchMedia("(max-width:980px)").matches; }
    function open(g) {
      if (!phone()) closeAll(g);
      g.classList.remove("an-fl");
      g.classList.add("an-open");
      g.firstChild.setAttribute("aria-expanded", "true");
      var r = g.querySelector(".an-m").getBoundingClientRect();
      if (r.right > innerWidth - 8) g.classList.add("an-fl");
    }
    groups().forEach(function (g, idx) {
      var t = g.firstChild, m = g.querySelector(".an-m");
      function items() { return [].slice.call(m.querySelectorAll(".an-i")); }
      t.addEventListener("click", function () { if (hoverOK && !phone()) open(g); else g.classList.contains("an-open") ? close(g) : open(g); });
      if (hoverOK) {
        g.addEventListener("mouseenter", function () { clearTimeout(timers.c); timers.o = setTimeout(function () { open(g); }, 70); });
        g.addEventListener("mouseleave", function () { clearTimeout(timers.o); timers.c = setTimeout(function () { close(g); }, 220); });
      }
      t.addEventListener("keydown", function (e) {
        if (e.key === "ArrowDown" || e.key === "Enter" || e.key === " ") { e.preventDefault(); open(g); items()[0].focus(); }
        else if (e.key === "ArrowRight" || e.key === "ArrowLeft") {
          var all = groups(), n = all[idx + (e.key === "ArrowRight" ? 1 : -1)];
          if (n) { e.preventDefault(); n.firstChild.focus(); if (g.classList.contains("an-open")) { open(n); } }
        } else if (e.key === "Escape") close(g);
      });
      m.addEventListener("keydown", function (e) {
        var it = items(), i = it.indexOf(document.activeElement);
        if (e.key === "ArrowDown") { e.preventDefault(); it[(i + 1) % it.length].focus(); }
        else if (e.key === "ArrowUp") { e.preventDefault(); it[(i - 1 + it.length) % it.length].focus(); }
        else if (e.key === "Home") { e.preventDefault(); it[0].focus(); }
        else if (e.key === "End") { e.preventDefault(); it[it.length - 1].focus(); }
        else if (e.key === "Escape") { e.preventDefault(); close(g); t.focus(); }
        else if (e.key === "ArrowRight" || e.key === "ArrowLeft") {
          var all = groups(), n = all[idx + (e.key === "ArrowRight" ? 1 : -1)];
          if (n) { e.preventDefault(); open(n); n.querySelector(".an-i").focus(); }
        }
      });
      g.addEventListener("focusout", function (e) { if (!phone() && e.relatedTarget && !g.contains(e.relatedTarget)) close(g); });
    });
    CUR = { root: root, mb: mb, closeAll: closeAll };
    if (!wire.done) {
      wire.done = 1;
      document.addEventListener("click", function (e) { if (!CUR.root.contains(e.target) && !(window.matchMedia && matchMedia("(max-width:980px)").matches)) CUR.closeAll(); });
      document.addEventListener("keydown", function (e) {
        if (e.key === "Escape") { CUR.closeAll(); CUR.root.classList.remove("an-mo"); CUR.mb.setAttribute("aria-expanded", "false"); }
        var tg = e.target, typing = tg && (/^(INPUT|TEXTAREA|SELECT)$/.test(tg.tagName) || tg.isContentEditable);
        if ((e.key === "/" && !typing && !e.ctrlKey && !e.metaKey && !e.altKey) || ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k")) {
          e.preventDefault(); quick();
        }
      });
      window.addEventListener("hashchange", function () { mark(CUR.root); });
    }
    mb.addEventListener("click", function () {
      var on = !root.classList.contains("an-mo");
      var hd = root.closest("header");
      root.style.setProperty("--anav-top", (hd ? Math.round(hd.getBoundingClientRect().bottom) : 52) + "px");
      root.classList.toggle("an-mo", on);
      mb.setAttribute("aria-expanded", on ? "true" : "false");
    });
    qs.addEventListener("click", quick);
  }

  /* quick jump to any page */
  var Q, CUR;
  var DETAIL = [
  ];
  function flat() {
    var out = DETAIL.map(function (d) { return [d[0], d[1], "Map detail", d[2] + " " + d[3]]; });
    GROUPS.forEach(function (g) {
      if (g.href) out.push([g.href, g.label, "", g.kw || ""]);
      else g.items.forEach(function (it) { if (it[0]) out.push([it[0], it[1], g.label, (it[2] || "") + " " + (it[3] || "")]); });
    });
    return out;
  }
  /* site search: an inline box in the header with a dropdown of results (no pop-out).
     Catalog: site_search.json (stories, blog, story indicators, actors, families, CVEs, countries, reference sets),
     every menu page, and a live exact lookup in the sharded ARGOS-Data indicator files for IPs, domains, hashes and URLs. */
  var CAT = null, CATP = null;
  var KN = { "Research papers (arXiv cs.CR)": "Research paper", "ICS vendor advisories (CSAF)": "ICS advisory", "Indicators (open feeds)": "Indicator (feeds)",
    "Sanctioned entities (UN and OFAC)": "Sanctioned entity", "Designated groups (OFAC)": "Designated group", "Wanted persons (FBI)": "Wanted (FBI)",
    "Wanted persons (EU Most Wanted)": "Wanted (EU)", "Map points (C2, outages, hazards)": "Map point", "Justice and law-enforcement news": "Law enforcement" };
  var ORD = ["Page", "Indicator", "Threat story", "Blog post", "Indicator in a story", "Threat actor", "Malware family", "Exploited CVE", "Ransomware group", "Country", "Story candidate"];
  function catalog() {
    if (CAT) return Promise.resolve(CAT);
    if (!CATP) CATP = fetch("site_search.json").then(function (r) { return r.ok ? r.json() : { rows: [] }; }).catch(function () { return { rows: [] }; })
      .then(function (j) { CAT = (j.rows || []).map(function (r) { return [KN[r[0]] || r[0], r[1], r[2], r[3], (r[0] + " " + r[1] + " " + r[2] + " " + (r[4] || "")).toLowerCase()]; }); return CAT; });
    return CATP;
  }
  function iocType(q) {
    if (/^[0-9a-f]{32}$|^[0-9a-f]{40}$|^[0-9a-f]{64}$/.test(q)) return "hash";
    if (/^https?:\/\//.test(q)) return "url";
    if (/^(\d{1,3}\.){3}\d{1,3}$/.test(q)) return "ip";
    if (/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(q) && !/\.html?$/.test(q)) return "domain";
    return "";
  }
  function shard(v) { var b = new TextEncoder().encode(v), h = 0x811C9DC5; for (var i = 0; i < b.length; i++) { h ^= b[i]; h = Math.imul(h, 0x01000193) >>> 0; } return ("0" + (h & 255).toString(16)).slice(-2); }
  var IOCC = {};
  function iocHit(v) {
    if (IOCC[v] !== undefined) return Promise.resolve(IOCC[v]);
    return fetch("data/ioc_tags/" + shard(v) + ".json").then(function (r) { return r.ok ? r.json() : {}; }).catch(function () { return {}; })
      .then(function (m) { IOCC[v] = m[v] || null; return IOCC[v]; });
  }
  function quick() { var i = document.querySelector(".anav .an-sx input"); if (i) { i.focus(); i.select(); } }
  /* command palette: actions alongside search results. Rows whose link starts "#act:" run here instead of navigating. */
  var SUGG = [["Do", "Today\u2019s Daily brief", "Threat level, what to patch first and what to ask your team", "brief.html"],
    ["Do", "Email me today\u2019s brief", "Opens your own email app, or get it every morning", "brief.html#email"],
    ["Do", "Edit my watchlist", "Vendors, places and groups to highlight across the site", "brief.html#watch"],
    ["Do", "Investigate an indicator or file", "IP, domain, hash, URL, CVE, or drop in a sample", "investigate.html"],
    ["Do", "Hunt through a log file", "Windows .evtx, JSON or CSV, checked in your browser", "hunt.html"],
    ["Do", "Triage a suspicious email", "Drop the .eml: authentication, sender, links and attachments", "investigate.html#t=email"],
    ["Do", "Check my software for exploited flaws", "Paste an inventory, SBOM or package file", "investigate.html#t=exp"],
    ["Do", "Look up a list of indicators", "Paste an alert; export CSV or STIX", "investigate.html#t=bulk"],
    ["Do", "Open the case board", "Collect actors, CVEs, indicators and notes; the case lives in the link or a JSON file", "case.html"],
    ["Do", "Check coverage and trust", "How many links are documented, single-source or corroborated, how fresh the data is, and the gaps", "trust.html"],
    ["Do", "See converging signals and intelligence gaps", "Leads for review, with sources", "convergence.html"],
    ["Do", "See inferred links between actors", "Shared techniques and tools, rarity weighted", "correlations.html"],
    ["Do", "Compare two countries", "Type \u201ccompare Iran and China\u201d, or Ctrl+click on the Map", "globe.html"],
    ["Do", "Download data", "STIX, MISP, CSV and JSON exports", "system.html#v=status&h=sources"]];
  function tcase(x) { return x.trim().replace(/\s+/g, " ").replace(/\b([a-z])/g, function (m) { return m.toUpperCase(); }); }
  function actions(raw, q) {
    var A = [], m;
    if ((m = q.match(/^cve-\d{4}-\d{4,}$/))) {
      var c = raw.toUpperCase();
      A.push(["Do", "Look up " + c, "Exploited status, exploit likelihood and the full dossier", "investigate.html?q=" + encodeURIComponent(c)]);
      A.push(["Do", "Show " + c + " in Exploited vulnerabilities", "", "vulns.html?q=" + encodeURIComponent(c)]);
    }
    if ((m = q.match(/^(?:compare\s+)(.+?)\s+(?:vs\.?|versus|and|with|to)\s+(.+)$/) || q.match(/^(.+?)\s+(?:vs\.?|versus)\s+(.+)$/))) {
      var a = tcase(m[1]), b = tcase(m[2]);
      A.push(["Do", "Compare " + a + " and " + b, "Side by side on the Map: overview, political, economic, people, cyber and more", "globe.html#cmp=" + encodeURIComponent(a + "|" + b)]);
    }
    if ((m = raw.match(/^(?:watch|follow|track|add)\s+(.+?)(?:\s+to\s+(?:my\s+)?watch ?list)?$/i))) {
      var wt = /[A-Z]/.test(m[1]) ? m[1].trim() : tcase(m[1]);
      A.push(["Do", "Add \u201c" + wt + "\u201d to my watchlist", "Highlighted on every page, saved in this browser only", "#act:watch:" + encodeURIComponent(wt)]);
    }
    if (/\b(phish|suspicious e-?mail|eml|headers?)\b/.test(q)) A.push(SUGG[4]);
    if (/\b(sbom|inventory|exposure|exposed|my software|package)\b/.test(q)) A.push(SUGG[5]);
    if (/\b(e-?mail me|mail me|inbox|subscribe|newsletter)\b/.test(q)) A.push(SUGG[1]);
    if (/\bwatch ?list\b/.test(q) && !/^(watch|follow|track|add)\s/.test(q)) A.push(SUGG[2]);
    return A;
  }
  function addWatch(term) {
    return catalog().then(function (C) {
      var t = term.toLowerCase(), k = "v";
      for (var i = 0; i < C.length; i++) if (C[i][1].toLowerCase() === t) { k = C[i][0] === "Country" ? "c" : /actor|group|family/i.test(C[i][0]) ? "g" : "v"; break; }
      var W; try { W = JSON.parse(localStorage.getItem("argos_watch") || "{}"); } catch (e) { W = {}; }
      W.v = W.v || []; W.c = W.c || []; W.g = W.g || [];
      if (!W.v.concat(W.c, W.g).some(function (x) { return x.toLowerCase() === t; })) W[k].push(term);
      try { localStorage.setItem("argos_watch", JSON.stringify(W)); } catch (e) {}
      try { window.dispatchEvent(new Event("argos-watch")); } catch (e) {}
      toast("Watching \u201c" + term + "\u201d. It is highlighted wherever it appears.");
    });
  }
  function toast(msg) {
    var t = document.getElementById("an-toast"); if (!t) { t = document.createElement("div"); t.id = "an-toast"; t.setAttribute("role", "status"); document.body.appendChild(t); }
    t.textContent = msg; t.classList.add("on"); clearTimeout(t._h); t._h = setTimeout(function () { t.classList.remove("on"); }, 3200);
  }
  function go(r) { if (!r) return; if (r[3].indexOf("#act:watch:") === 0) { addWatch(decodeURIComponent(r[3].slice(11))); return true; } location.href = r[3]; }
  function initSearch() {
    var box = document.querySelector(".anav .an-sx"); if (!box || box.dataset.on) return; box.dataset.on = "1";
    var inp = box.querySelector("input"), dd = box.querySelector(".an-sxd"), pages = flat(), cur = 0, shown = [], seq = 0;
    function open(o) { dd.hidden = !o; inp.setAttribute("aria-expanded", o ? "true" : "false"); box.classList.toggle("on", o); }
    function paint() {
      var html = "", last = "";
      shown.forEach(function (r, i) {
        if (r[0] !== last) { html += '<div class="an-sxh" role="presentation">' + esc(r[0]) + "</div>"; last = r[0]; }
        html += '<a role="option" href="' + esc(r[3]) + '" class="an-sxr' + (i === cur ? " on" : "") + '" data-i="' + i + '"><span>' + esc(r[1]) + "</span>" + (r[2] ? "<small>" + esc(r[2]) + "</small>" : "") + "</a>";
      });
      dd.innerHTML = html || '<div class="an-sxe">No matches.</div>';
      var on = dd.querySelector(".an-sxr.on"); if (on && on.scrollIntoView) on.scrollIntoView({ block: "nearest" });
    }
    function run() {
      var raw = inp.value.trim(), q = raw.toLowerCase(), my = ++seq;
      if (!q) { shown = SUGG.slice(); cur = 0; paint(); open(true); return; }
      var acts = actions(raw, q), q2 = q.replace(/^(go to|goto|open|show me|show)\s+/, "");
      var w = q2.split(/\s+/).filter(Boolean), t = iocType(q);
      var pg = pages.filter(function (r) { var h = (r[1] + " " + r[2] + " " + r[3]).toLowerCase(); return w.every(function (x) { return h.indexOf(x) > -1; }); })
        .slice(0, 4).map(function (r) { return ["Page", r[1], r[2], r[0]]; });
      catalog().then(function (C) {
        if (my !== seq) return;
        var hits = [], per = {};
        for (var i = 0; i < C.length && hits.length < 4000; i++) { var r = C[i]; if (w.every(function (x) { return r[4].indexOf(x) > -1; })) hits.push(r); }
        hits.sort(function (a, b) {
          var sa = a[1].toLowerCase(), sb = b[1].toLowerCase();
          var ra = sa === q ? 0 : sa.indexOf(q) === 0 ? 1 : sa.indexOf(q) > -1 ? 2 : 3, rb = sb === q ? 0 : sb.indexOf(q) === 0 ? 1 : sb.indexOf(q) > -1 ? 2 : 3;
          var ka = ORD.indexOf(a[0]), kb = ORD.indexOf(b[0]); if (ka < 0) ka = 99; if (kb < 0) kb = 99;
          return ra - rb || ka - kb;
        });
        var keep = [];
        hits.forEach(function (r) { per[r[0]] = (per[r[0]] || 0) + 1; if (per[r[0]] <= 5) keep.push([r[0], r[1], r[2], r[3]]); });
        keep.sort(function (a, b) { var ka = ORD.indexOf(a[0]), kb = ORD.indexOf(b[0]); return (ka < 0 ? 99 : ka) - (kb < 0 ? 99 : kb); });
        var groups = []; keep.forEach(function (r) { if (groups.indexOf(r[0]) < 0) groups.push(r[0]); });
        keep = keep.filter(function (r) { return groups.indexOf(r[0]) < 9; });
        var more = [["More", "Investigate \u201c" + raw + "\u201d", "Indicator lookup and full dossier", "investigate.html?q=" + encodeURIComponent(raw)],
                    ["More", "Search all data for \u201c" + raw + "\u201d", "Data Lab: news, graph and every dataset", "datalab.html#q=" + encodeURIComponent(raw)]];
        shown = acts.concat(pg, keep, more); if (cur >= shown.length) cur = 0; paint(); open(true);
        if (t && t !== "url") iocHit(q).then(function (h) {
          if (my !== seq) return;
          var row = h ? ["Indicator", raw, ("Tagged in ARGOS-Data · " + [h.a, h.f].filter(Boolean).join(" · ")).replace(/ · $/, ""), "investigate.html?q=" + encodeURIComponent(raw)]
                      : ["Indicator", raw, "Not in the tagged indicators · check every feed", "investigate.html?q=" + encodeURIComponent(raw)];
          shown = shown.filter(function (r) { return r[0] !== "Indicator"; }); shown.splice(acts.length + pg.length, 0, row); paint();
        });
      });
    }
    var tm; inp.addEventListener("input", function () { cur = 0; clearTimeout(tm); tm = setTimeout(run, 90); });
    inp.addEventListener("focus", function () { catalog(); run(); });
    inp.addEventListener("keydown", function (e) {
      if (e.key === "ArrowDown") { e.preventDefault(); if (dd.hidden) run(); cur = Math.min(cur + 1, shown.length - 1); paint(); }
      else if (e.key === "ArrowUp") { e.preventDefault(); cur = Math.max(cur - 1, 0); paint(); }
      else if (e.key === "Enter") { e.preventDefault(); var r = shown[cur]; if (r) { if (go(r)) { inp.value = ""; open(false); } } else if (inp.value.trim()) location.href = "investigate.html?q=" + encodeURIComponent(inp.value.trim()); }
      else if (e.key === "Escape") { e.preventDefault(); open(false); inp.blur(); }
    });
    dd.addEventListener("mousemove", function (e) { var a = e.target.closest && e.target.closest(".an-sxr"); if (a && +a.dataset.i !== cur) { cur = +a.dataset.i; [].forEach.call(dd.querySelectorAll(".an-sxr"), function (x) { x.classList.toggle("on", +x.dataset.i === cur); }); } });
    dd.addEventListener("mousedown", function (e) { e.preventDefault(); });
    dd.addEventListener("click", function (e) { var a = e.target.closest && e.target.closest(".an-sxr"); if (a && /^#act:/.test(a.getAttribute("href"))) { e.preventDefault(); go(shown[+a.dataset.i]); inp.value = ""; open(false); } });
    document.addEventListener("mousedown", function (e) { if (!box.contains(e.target)) open(false); });
  }
  setTimeout(function tryInit() { if (document.querySelector(".anav .an-sx")) initSearch(); else setTimeout(tryInit, 300); }, 0);

  window.argosQuick = function () { quick(); };

  /* put the menu in place: fill the static placeholder, or inject into a compiled page's header */
  function ensure() {
    var ph = document.getElementById("anav");
    if (ph && ph.getAttribute("data-built")) return true;
    if (ph) {
      var fresh = build();
      fresh.setAttribute("data-built", "1");
      ph.parentNode.replaceChild(fresh, ph);
      return true;
    }
    var hd = document.querySelector("header.hd") || document.querySelector("header");
    if (!hd) return false;
    [].forEach.call(hd.querySelectorAll("nav"), function (n) { n.style.display = "none"; });
    var root = build();
    root.setAttribute("data-built", "1");
    hd.appendChild(root);
    var cs = getComputedStyle(hd);
    if (cs.position === "static") hd.style.position = "relative";
    hd.style.zIndex = "2147483000";
    return true;
  }

  function start() {
    var style = el("style", null, CSS);
    style.id = "anav-css";
    document.head.appendChild(style);
    ensure();
    if (!document.getElementById("anav") || !document.querySelector("#anav[data-built]")) {
      var pend = false;
      new MutationObserver(function () {
        if (pend) return;
        pend = true;
        setTimeout(function () { pend = false; if (!document.querySelector("#anav[data-built]")) ensure(); }, 250);
      }).observe(document.documentElement, { childList: true, subtree: true });
    }
  }
  if (document.readyState === "loading" && !document.getElementById("anav")) document.addEventListener("DOMContentLoaded", start);
  else start();
  /* publish the header height so fixed side panels (country dossier) can sit below it */
  function setH() {
    var h = document.querySelector("header"), b = h ? Math.ceil(h.getBoundingClientRect().bottom) : 0;
    document.documentElement.style.setProperty("--an-h", Math.max(0, b) + "px");
  }
  window.addEventListener("resize", setH);
  document.addEventListener("DOMContentLoaded", function () { setH(); setTimeout(setH, 400); setTimeout(setH, 1500); });
  setInterval(setH, 2000);
})();

/* Logo eye swirls in on every page load (skipped when the visitor prefers reduced motion). */
(function(){try{if(matchMedia("(prefers-reduced-motion: reduce)").matches)return;var s=document.createElement("style");s.id="argos-swirl";
s.textContent="@keyframes argosSwirl{0%{transform:rotate(-540deg) translateX(46px) scale(.1);opacity:0}60%{opacity:1}100%{transform:none;opacity:1}}@keyframes argosOrbit{to{transform:rotate(360deg)}}.brand .eyeo{animation:argosSwirl 1.5s cubic-bezier(.16,.84,.3,1) 1.1s both;transform-origin:50% 50%;transform-box:fill-box}.brand:hover .eyeo{animation:argosOrbit 1.2s linear infinite}";
document.head.appendChild(s)}catch(_){}})();

/* site-wide blink on load */
(function(){if(window.__argosBlink)return;var s=document.createElement("script");s.src="argos_blink.js";document.head.appendChild(s)})();

/* shared motion effects */
(function(){if(window.__argosFx)return;var s=document.createElement("script");s.src="argos_fx.js";document.head.appendChild(s)})();

/* an-center: on full-width compiled pages (map, by-country) keep the menu centred like the other pages */
(function(){var s=document.createElement("style");s.id="an-center";s.textContent="header[data-brand] .anav{margin-left:auto;margin-right:auto}";document.head.appendChild(s)})();

/* an-pill: the main menu is a glass pill, same look as the Pulse page menu */
(function(){var s=document.createElement("style");s.id="an-pill";s.textContent=
"header .anav{gap:4px;padding:5px;border-radius:99px;background:rgba(255,255,255,.7);-webkit-backdrop-filter:blur(22px) saturate(1.4);backdrop-filter:blur(22px) saturate(1.4);border:.5px solid rgba(60,60,67,.18)}"+
"header .anav .an-t{font:500 12.5px -apple-system,BlinkMacSystemFont,'Segoe UI',system-ui,sans-serif;padding:6px 11px;min-height:0;border-radius:99px}"+
"@media (min-width:0px){header .anav{background:rgba(18,22,32,.56);border:.5px solid rgba(255,255,255,.10)}"+
"header .anav .an-t{color:rgba(235,240,255,.58)}header .anav .an-t:hover,header .anav .an-g.an-open>.an-t{color:#f2f4f8;background:rgba(255,255,255,.10)}"+
"header .anav .an-t[aria-current],header .anav .an-g.an-cur>.an-t{color:#f2f4f8;background:rgba(255,255,255,.14)}}";
document.head.appendChild(s)})();


/* an-brand: bigger logo, and the menu truly centred (logo and an equal spacer share the free space) */
(function(){var s=document.createElement("style");s.id="an-brand";s.textContent=
"header .brand b{font-size:clamp(18px,2vw,25px)!important}header .brand .eyeo,header[data-brand] h1 svg{width:1.1em;margin:0 .17em 0 .03em!important}header[data-brand] h1{font-size:clamp(18px,2vw,25px)!important}"+
"@media (min-width:900px){header>.brand,header[data-brand]>h1{flex:1 1 0;min-width:0}header>.anav{flex:0 0 auto;margin-left:0!important;margin-right:0!important;order:1}header::after{content:'';flex:1 1 0;order:2;min-width:0}}";
document.head.appendChild(s)})();

/* an-sheet: on phones the menu is a full-height sheet in the iOS grouped-list style.
   Every category is a row you tap to expand; several can stay open; the current page's category opens first. */
(function(){
var css=
"@media (max-width:980px){"+
"html header .anav{background:none!important;border:0!important;padding:0!important;border-radius:0!important;-webkit-backdrop-filter:none!important;backdrop-filter:none!important;gap:8px}"+
"html .anav .an-mb{background:rgba(120,120,128,.24)!important;color:inherit;font:600 15px -apple-system,BlinkMacSystemFont,system-ui,sans-serif;min-height:40px;padding:0 16px;border-radius:99px;-webkit-tap-highlight-color:transparent}"+
"html .anav .an-qs{width:40px;height:40px;background:rgba(120,120,128,.24)}"+
"html .anav .an-ml{position:fixed!important;left:0!important;right:0!important;top:var(--anav-top,56px)!important;bottom:auto!important;height:calc(100vh - var(--anav-top,56px))!important;height:calc(100dvh - var(--anav-top,56px))!important;max-height:none!important;width:auto!important;box-sizing:border-box!important;display:none;flex-direction:column;gap:10px!important;padding:14px 16px calc(28px + env(safe-area-inset-bottom))!important;border:0!important;background:rgba(242,242,247,.995)!important;-webkit-backdrop-filter:blur(30px) saturate(1.6);backdrop-filter:blur(30px) saturate(1.6);overflow-y:auto!important;-webkit-overflow-scrolling:touch;overscroll-behavior:contain;z-index:2147483100!important;color:#000}"+
"html .anav.an-mo .an-ml{display:flex!important;animation:anSheet .22s cubic-bezier(.2,.8,.2,1)}"+
"@keyframes anSheet{from{opacity:0;transform:translateY(-10px)}to{opacity:1;transform:none}}"+
"html .anav .an-ml>.an-t,html .anav .an-g{background:#fff;border-radius:14px;overflow:hidden;flex:0 0 auto}"+
"html .anav .an-ml>.an-t,html .anav .an-g>.an-t{display:flex!important;align-items:center;justify-content:space-between;width:100%;min-height:52px;padding:0 16px!important;font:600 17px -apple-system,BlinkMacSystemFont,system-ui,sans-serif!important;letter-spacing:0!important;text-transform:none!important;color:#000!important;border-radius:0!important;pointer-events:auto!important;-webkit-tap-highlight-color:rgba(120,120,128,.2)}"+
"html .anav .an-ml>.an-t::after{content:'';width:8px;height:8px;border-right:2px solid rgba(60,60,67,.35);border-top:2px solid rgba(60,60,67,.35);transform:rotate(45deg);margin-right:2px}"+
"html .anav .an-g>.an-t{background:none!important}"+
"html .anav .an-ml>.an-t .an-bd{margin-left:auto;margin-right:12px}html .anav .an-ml>.an-t{border-radius:14px!important}html .anav .an-qs{padding:0!important;flex:0 0 40px;color:inherit!important}html .anav .an-qs svg{width:18px;height:18px;display:block}"+
"html .anav .an-g>.an-t .an-n{margin-left:auto;margin-right:12px;font:500 15px -apple-system,system-ui,sans-serif;color:rgba(60,60,67,.6)}"+
"html .anav .an-g>.an-t .an-car{display:inline-block!important;width:8px;height:8px;border-right:2px solid rgba(60,60,67,.45);border-bottom:2px solid rgba(60,60,67,.45);transform:rotate(45deg) translate(-2px,-2px);opacity:1;margin-right:2px;transition:transform .2s}"+
"html .anav .an-g.an-open>.an-t .an-car{transform:rotate(-135deg) translate(-2px,-2px)}"+
"html .anav .an-g.an-cur>.an-t,html .anav .an-ml>.an-t[aria-current]{color:#0A63D6!important}"+
"html .anav .an-g>.an-m{display:none!important;position:static;min-width:0;padding:0 0 4px;margin:0;border:0;box-shadow:none;background:none}"+
"html .anav .an-g.an-open>.an-m{display:block!important;animation:none;border-top:.5px solid rgba(60,60,67,.18)}"+
"html .anav .an-m .an-i{display:block;min-height:48px;padding:10px 16px 10px 20px!important;border-radius:0!important;color:#000;position:relative}"+
"html .anav .an-m .an-i+.an-i::before{content:'';position:absolute;left:20px;right:0;top:0;border-top:.5px solid rgba(60,60,67,.18)}"+
"html .anav .an-m .an-ti{font:500 16px -apple-system,BlinkMacSystemFont,system-ui,sans-serif!important;color:inherit}"+
"html .anav .an-m .an-ds{font:400 13px/1.3 -apple-system,system-ui,sans-serif!important;color:rgba(60,60,67,.6)!important;margin-top:1px}"+
"html .anav .an-m .an-i[aria-current]{background:rgba(10,132,255,.1)}"+
"html .anav .an-m .an-i[aria-current] .an-ti{color:#0A63D6}"+
"html .gridc>*,html .col>*,html .grid>*,html main>div{min-width:0}html .card{min-width:0;max-width:100%}html main svg,html .card svg{max-width:100%}"+
"html table{display:block;max-width:100%;overflow-x:auto;-webkit-overflow-scrolling:touch}"+
"html.an-lock{overflow:hidden!important}html.an-lock #argosRw{display:none!important}"+
"html.an-lock header{-webkit-backdrop-filter:none!important;backdrop-filter:none!important;transform:none!important;filter:none!important}"+
"}"+
"@media (max-width:980px) and (min-width:0px){"+
"html .anav .an-ml{background:rgba(0,0,0,.99)!important;color:#fff}"+
"html .anav .an-ml>.an-t,html .anav .an-g{background:#1c1c1e}"+
"html .anav .an-ml>.an-t,html .anav .an-g>.an-t{color:#fff!important}"+
"html .anav .an-ml>.an-t::after,html .anav .an-g>.an-t .an-car{border-color:rgba(235,235,245,.35)}"+
"html .anav .an-g>.an-t .an-n{color:rgba(235,235,245,.6)}"+
"html .anav .an-g.an-cur>.an-t,html .anav .an-ml>.an-t[aria-current]{color:#4da3ff!important}"+
"html .anav .an-g>.an-m,html .anav .an-g.an-open>.an-m{border-color:rgba(84,84,88,.6)}"+
"html .anav .an-m .an-i{color:#fff}html .anav .an-m .an-i+.an-i::before{border-color:rgba(84,84,88,.6)}"+
"html .anav .an-m .an-ds{color:rgba(235,235,245,.6)!important}"+
"html .anav .an-m .an-i[aria-current]{background:rgba(10,132,255,.22)}html .anav .an-m .an-i[aria-current] .an-ti{color:#4da3ff}"+
"}";
var st=document.createElement("style");st.id="an-sheet";st.textContent=css;document.head.appendChild(st);
var MB='<svg width="16" height="16" viewBox="0 0 16 16" aria-hidden="true"><path d="M2 4h12M2 8h12M2 12h12" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/></svg>Menu';
var XB='<svg width="16" height="16" viewBox="0 0 16 16" aria-hidden="true"><path d="M3 3l10 10M13 3L3 13" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/></svg>Close';
function state(){var r=document.getElementById("anav");if(!r)return;var mb=r.querySelector(".an-mb"),on=r.classList.contains("an-mo");
 document.documentElement.classList.toggle("an-lock",on);
 if(mb&&mb.getAttribute("data-s")!==(on?"x":"m")){mb.innerHTML=on?XB:MB;mb.setAttribute("data-s",on?"x":"m");mb.setAttribute("aria-label",on?"Close menu":"Open menu")}
 if(on&&!r.getAttribute("data-first")){r.setAttribute("data-first","1");var cur=r.querySelector(".an-g.an-cur");if(cur&&!cur.classList.contains("an-open")){cur.classList.add("an-open");cur.firstChild.setAttribute("aria-expanded","true")}}
 [].forEach.call(r.querySelectorAll(".an-g>.an-t"),function(b){if(!b.querySelector(".an-n")){var n=b.parentNode.querySelectorAll(".an-i").length,c=b.querySelector(".an-car"),sp=document.createElement("span");sp.className="an-n";sp.textContent=n;b.insertBefore(sp,c)}});
}
document.addEventListener("click",function(e){var r=document.getElementById("anav");if(!r)return;
 if(e.target.closest&&e.target.closest(".an-ml a")&&r.classList.contains("an-mo")){r.classList.remove("an-mo");var mb=r.querySelector(".an-mb");if(mb)mb.setAttribute("aria-expanded","false")}
 setTimeout(state,0)},false);
document.addEventListener("keydown",function(){setTimeout(state,0)},false);
window.addEventListener("resize",function(){if(innerWidth>980){var r=document.getElementById("anav");if(r)r.classList.remove("an-mo");state()}});
})();

/* "Report an issue" button on every page except the Pulse home page and the report page itself. Opens report.html with this page filled in. */
(function () {
  try {
    var path = location.pathname, base = path.split("/").pop();
    if (window.__argosRpt || base === "" || /^(pulse|index|report)\.html$/i.test(base) || self !== top || /[?&]embed=1/.test(location.search)) return;
    window.__argosRpt = 1;
    function add() {
      if (document.getElementById("argos-rpt")) return;
      var st = document.createElement("style");
      st.textContent = "#argos-rpt{position:fixed;left:12px;bottom:12px;z-index:2147483000;display:inline-flex;align-items:center;gap:6px;min-height:34px;padding:6px 12px;border-radius:99px;background:rgba(40,40,44,.78);color:#fff;border:1px solid rgba(255,255,255,.18);-webkit-backdrop-filter:blur(8px);backdrop-filter:blur(8px);font:500 13px/1 var(--font,-apple-system,BlinkMacSystemFont,'Segoe UI',system-ui,sans-serif);text-decoration:none;opacity:.8}#argos-rpt:hover,#argos-rpt:focus-visible{opacity:1;outline:2px solid #0A84FF;outline-offset:2px}@media print{#argos-rpt{display:none}}";
      (document.head || document.documentElement).appendChild(st);
      var a = document.createElement("a");
      a.id = "argos-rpt"; a.href = "report.html"; a.textContent = "Report an issue";
      a.setAttribute("aria-label", "Report an issue with this page");
      function sync() { a.href = "report.html?p=" + encodeURIComponent(base + location.hash); }
      sync(); a.addEventListener("mousedown", sync); a.addEventListener("focus", sync); a.addEventListener("touchstart", sync, { passive: true });
      document.body.appendChild(a);
    }
    if (document.readyState !== "loading") add(); else document.addEventListener("DOMContentLoaded", add);
    window.addEventListener("load", function () { var a = document.getElementById("argos-rpt"); if (a && a !== document.body.lastElementChild) document.body.appendChild(a); });
  } catch (e) {}
})();
/* Machine-label tags next to headlines that have a label (see build_labels_feed.py). Loads on every page; does nothing when no headline matches. */
(function(){try{if(window.__argosLabelsLoaded)return;window.__argosLabelsLoaded=1;var x=document.createElement("script");x.src="labels_chips.js?v=2";x.async=true;var go=function(){if(/(?:^|\/)(research|today|system|world|cyber|datalab|graph|status|coverage|feeds|datasets|report|about)\.html$/i.test(location.pathname))return;(window.requestIdleCallback||function(f){setTimeout(f,1200)})(function(){document.head.appendChild(x)})};if(document.readyState==="complete")go();else window.addEventListener("load",go)}catch(e){}})();
/* News page: every machine-labeled article per country, loaded on demand (see build_labels_all.py, labels_all.js). Only runs on country-news.html. */
(function(){try{if(window.__argosAllLoaded||!/country-news\.html$/i.test(location.pathname))return;window.__argosAllLoaded=1;var x=document.createElement("script");x.src="labels_all.js?v=2";x.async=true;document.head.appendChild(x)}catch(e){}})();

/* ===== Redesign layer (2026-12). One masthead menu on every page, drawn from the design tokens. =====
   Replaces the glass pill: words sit on the bar, the current page gets a rule under it, Alerts and System are icons. */
(function(){try{
var s=document.createElement("style");s.id="an-redesign";s.textContent=
"header .anav,html .anav{gap:2px;padding:0!important;border:0!important;border-radius:0!important;background:none!important;-webkit-backdrop-filter:none!important;backdrop-filter:none!important;font:500 14px/1.2 var(--a-sans,system-ui,sans-serif)}"+
"header .anav .an-t,html .anav .an-t{font:500 14px/1 var(--a-sans,system-ui,sans-serif);letter-spacing:0;color:var(--a-ink-2,#b4b0a8);padding:0 11px;min-height:36px;border-radius:var(--a-r-s,6px);background:none;position:relative}"+
"header .anav .an-t:hover,header .anav .an-g.an-open>.an-t,html .anav .an-t:hover,html .anav .an-g.an-open>.an-t{color:var(--a-ink,#f3f1ec);background:var(--a-wash,rgba(255,255,255,.06))}"+
"header .anav .an-t[aria-current],header .anav .an-g.an-cur>.an-t,html .anav .an-t[aria-current],html .anav .an-g.an-cur>.an-t{color:var(--a-ink,#f3f1ec);background:none}"+
"html .anav .an-ml>.an-t[aria-current]::before,html .anav .an-g.an-cur>.an-t::before{content:'';position:absolute;left:11px;right:11px;bottom:2px;height:2px;border-radius:1px;background:var(--a-ink,#f3f1ec)}"+
"html .anav .an-t:focus-visible,html .anav .an-i:focus-visible,html .anav .an-qs:focus-visible{outline:2px solid var(--a-iris,#c6f24e);outline-offset:1px}"+
"html .anav .an-lb{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}"+
"html .anav .an-ic{padding:0 9px;gap:5px}html .anav .an-ic .an-car{display:none}"+
"html .anav .an-m{border-radius:var(--a-r-l,14px);background:var(--a-raised,#1b1b1e);border:1px solid var(--a-line-strong,rgba(255,255,255,.2));box-shadow:0 18px 48px rgba(0,0,0,.5);padding:6px;min-width:300px}"+
"html .anav .an-i{border-radius:var(--a-r-s,6px);padding:9px 12px}html .anav .an-i .an-ti{font:600 14px/1.3 var(--a-sans,system-ui,sans-serif)}html .anav .an-i .an-ds{font:400 12.5px/1.35 var(--a-sans,system-ui,sans-serif);color:var(--a-ink-2,#b4b0a8)}"+
"html .anav .an-i:hover,html .anav .an-i:focus{background:var(--a-wash-strong,rgba(255,255,255,.12))}html .anav .an-i[aria-current]{background:var(--a-wash,rgba(255,255,255,.06))}html .anav .an-i[aria-current] .an-ti::after{background:var(--a-iris,#c6f24e)}"+
"html .anav .an-bd{background:var(--a-orange,#ff9f2e);color:var(--a-ink-inverse,#0b0b0c);font:700 12px/16px var(--a-mono,monospace);min-width:16px;height:16px;border-radius:8px;padding:0 4px}html .anav .an-bd.an-hi{background:var(--a-red,#ff5a4f);color:var(--a-ink-inverse,#0b0b0c)}"+
"html .anav .an-qs svg{width:18px;height:18px;flex:none}html .anav .an-qs{padding:0!important;min-height:0;width:36px;height:36px;border-radius:var(--a-r-s,6px);background:none;color:var(--a-ink-2,#b4b0a8)}html .anav .an-qs:hover{background:var(--a-wash,rgba(255,255,255,.06));color:var(--a-ink,#f3f1ec)}"+
"html .anav-q{background:rgba(0,0,0,.6);-webkit-backdrop-filter:blur(8px);backdrop-filter:blur(8px);font:15px/1.3 var(--a-sans,system-ui,sans-serif)}html .anav-q .bx{background:var(--a-raised,#1b1b1e);border:1px solid var(--a-line-strong,rgba(255,255,255,.2));border-radius:var(--a-r-l,14px)}html .anav-q li a{border-radius:var(--a-r-s,6px);min-height:44px;align-items:center}html .anav-q li a.on{background:var(--a-wash-strong,rgba(255,255,255,.12))}html .anav-q li a small,html .anav-q .ft{font-family:var(--a-mono,monospace);font-size:12px;color:var(--a-ink-3,#918d85)}"+
/* masthead: brand left, menu right of it; they share a grid so they cannot overlap */
"header .brand b{font-size:15px!important}header .brand .eyeo,header[data-brand] h1 svg{width:1.5em!important;margin:0 .12em!important}header[data-brand] h1{font-size:15px!important}"+
"html.emb #argos-rpt{display:none!important}@media (min-width:981px){html:not(.emb) header{display:grid!important;grid-template-columns:auto minmax(0,1fr);align-items:center;column-gap:28px}header>.brand,header[data-brand]>h1{flex:none;min-width:max-content}header>.anav{justify-self:start;margin:0!important;order:0}header::after{content:none!important}header>.anav .an-ml{flex-wrap:nowrap}"+
"html .anav .an-ml{gap:2px}html .anav .an-ml>.an-ic:first-of-type,html .anav .an-ml>.an-t.an-ic{margin-left:10px}html .anav{width:100%}html .anav .an-ml{flex:1}html .anav .an-ml>a.an-ic{margin-left:auto}}"+
"@media (min-width:981px) and (max-width:1120px){header .brand b em{display:none}}"+
/* phone sheet in the same language */
"@media (max-width:980px){html .anav .an-mb,html .anav .an-qs{background:var(--a-wash-strong,rgba(255,255,255,.12))!important;border-radius:var(--a-r-pill,999px);min-height:44px;font:600 15px var(--a-sans,system-ui,sans-serif)}html .anav .an-qs{width:44px;height:44px;flex:0 0 44px}"+
"html .anav .an-ml{background:var(--a-ground,#0b0b0c)!important;color:var(--a-ink,#f3f1ec)}html .anav .an-ml>.an-t,html .anav .an-g{background:var(--a-surface,#131315);border:1px solid var(--a-line,rgba(255,255,255,.1));border-radius:var(--a-r-m,10px)!important}"+
"html .anav .an-ml>.an-t,html .anav .an-g>.an-t{color:var(--a-ink,#f3f1ec)!important;font:600 17px var(--a-sans,system-ui,sans-serif)!important}html .anav .an-lb{position:static;width:auto;height:auto;clip:auto;overflow:visible}html .anav .an-ico{display:none}"+
"html .anav .an-ml>.an-t[aria-current]::before,html .anav .an-g.an-cur>.an-t::before{content:none}html .anav .an-g.an-cur>.an-t,html .anav .an-ml>.an-t[aria-current]{color:var(--a-ink,#f3f1ec)!important;box-shadow:inset 3px 0 0 var(--a-iris,#c6f24e)}"+
"html .anav .an-m .an-i{color:var(--a-ink,#f3f1ec)}html .anav .an-m .an-ti{font:500 16px var(--a-sans,system-ui,sans-serif)!important}html .anav .an-m .an-ds{color:var(--a-ink-2,#b4b0a8)!important;font-family:var(--a-sans,system-ui,sans-serif)!important}html .anav .an-m .an-i[aria-current]{background:var(--a-wash,rgba(255,255,255,.06))}html .anav .an-m .an-i[aria-current] .an-ti{color:var(--a-ink,#f3f1ec)}html .anav .an-g>.an-m,html .anav .an-g.an-open>.an-m{border-color:var(--a-line,rgba(255,255,255,.1))}html .anav .an-ml>.an-t::after,html .anav .an-g>.an-t .an-car{border-color:var(--a-ink-3,#918d85)!important}html .anav .an-g>.an-t .an-n{color:var(--a-ink-3,#918d85)}}"+
/* helpers that used to float over content now sit in the page flow */
"#argos-rpt{position:static!important;display:flex!important;width:max-content;margin:8px auto 28px max(16px,calc((100vw - 1180px)/2 + 16px))!important;min-height:44px!important;padding:0 2px!important;background:none!important;border:0!important;box-shadow:none!important;-webkit-backdrop-filter:none!important;backdrop-filter:none!important;color:var(--a-ink-3,#918d85)!important;font:500 12px/1 var(--a-mono,monospace)!important;text-decoration:underline!important;text-underline-offset:3px}#argos-rpt:hover{color:var(--a-ink,#f3f1ec)!important}"+
"@media (min-width:981px){html .anav .an-n{display:none!important}}@media (prefers-reduced-motion:reduce){.brand .eyeo{animation:none!important}}";
document.head.appendChild(s);
}catch(_){}})();

/* Hub pages (News views, Cyber, World, Research, Today, System): the embedded view grows to its full height,
   so the page has one scrollbar; the address bar follows what is open; posts open as their own page. */
(function(){try{
if(self!==top)return;
function boot(){var f=document.getElementById("pnl");if(!f||f.tagName!=="IFRAME"||f.getAttribute("data-fit"))return;f.setAttribute("data-fit","1");
 var st=document.createElement("style");st.textContent="html.hubfs,html.hubfs body{height:auto!important;overflow:visible!important}html.hubfs body{display:block!important}html.hubfs main{display:block!important}html.hubfs #pnl{display:block;width:100%;min-height:60vh!important;flex:none!important;border-radius:0!important;background:none!important}html.hubfs .foot{display:flex!important}.hubtools{margin-top:-8px!important}.hubtools a{color:var(--a-ink-3,#918d85);font:500 12px var(--a-mono,monospace)!important}";document.head.appendChild(st);
 var ro=null;
 function fit(){try{var d=f.contentDocument;if(!d||!d.body)return;var h=Math.ceil(Math.max(d.body.getBoundingClientRect().height,d.body.scrollHeight>d.documentElement.clientHeight+4?d.body.scrollHeight:0))+24;var big=h>24000;d.documentElement.style.overflow=big?"auto":"hidden";var want=big?Math.round(innerHeight-120):Math.max(h,Math.round(innerHeight*.6));if(Math.abs(want-f.clientHeight)>2)f.style.setProperty("height",want+"px","important")}catch(e){}}
 function into(){try{var w=f.contentWindow,d=f.contentDocument;if(!d||!d.body)return;
   d.documentElement.style.overflow="hidden";d.documentElement.style.height="auto";d.body.style.height="auto";d.body.style.minHeight="0";
   if(ro)ro.disconnect();if(window.ResizeObserver){ro=new ResizeObserver(fit);ro.observe(d.body)}
   new w.MutationObserver(function(){clearTimeout(into.t);into.t=setTimeout(fit,60)}).observe(d.body,{childList:true,subtree:true});
   fit();setTimeout(fit,300);setTimeout(fit,1200);
   function jump(){var id=decodeURIComponent((w.location.hash||"").slice(1)),el=id&&d.getElementById(id),y=f.getBoundingClientRect().top+scrollY+(el?el.getBoundingClientRect().top:0)-72;
     try{var p=new URLSearchParams(location.hash.slice(1));if(id)p.set("h",id);else p.delete("h");history.replaceState(null,"","#"+p.toString())}catch(e){}
     setTimeout(function(){fit();scrollTo({top:Math.max(0,y),behavior:matchMedia("(prefers-reduced-motion: reduce)").matches?"auto":"smooth"})},80)}
   w.addEventListener("hashchange",jump);if(w.location.hash)setTimeout(jump,250);
   d.addEventListener("click",function(e){var a=e.target.closest&&e.target.closest("a[href]");if(!a)return;var h=a.getAttribute("href")||"";
     if(/^blog-[\w-]+\.html/.test(h)){e.preventDefault();top.location.href=h}},true);
 }catch(e){}}
 f.addEventListener("load",into);try{if(f.contentDocument&&f.contentDocument.readyState==="complete")into()}catch(e){}
 addEventListener("resize",fit)}
if(document.readyState==="loading")document.addEventListener("DOMContentLoaded",boot);else boot();
}catch(_){}})();

/* Accessibility helpers for every page, including the compiled map: a skip link, a main landmark target,
   names for unlabelled fields and for the globe canvas. */
(function(){try{
if(self!==top||/[?&]embed=1/.test(location.search))return;
function run(){
 var m=document.querySelector("main,[role=main]");
 if(m&&!document.querySelector(".a-skip,.skip")){if(!m.id)m.id="main";var a=document.createElement("a");a.className="a-skip";a.href="#"+m.id;a.textContent="Skip to content";
  if(!document.getElementById("an-skip-css")){var st=document.createElement("style");st.id="an-skip-css";st.textContent=".a-skip{position:absolute;left:8px;top:-80px;z-index:2147483600;background:var(--a-action,#f3f1ec);color:var(--a-action-ink,#0b0b0c)!important;padding:10px 14px;border-radius:6px;font:600 13px var(--a-sans,system-ui,sans-serif);text-decoration:none!important}.a-skip:focus{top:8px}";document.head.appendChild(st)}
  document.body.insertBefore(a,document.body.firstChild);if(!m.hasAttribute("tabindex"))m.setAttribute("tabindex","-1")}
 if(m&&!document.querySelector("h1")){var h=document.createElement("h1");h.className="a-sr";h.style.cssText="position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap";h.textContent=(document.title.split("\u00b7").pop()||document.title).trim();m.insertBefore(h,m.firstChild)}
 name()}
function name(){
 [].forEach.call(document.querySelectorAll("input:not([type=hidden]),select,textarea"),function(e){
  if(e.getAttribute("aria-label")||e.getAttribute("aria-labelledby")||(e.id&&document.querySelector('label[for="'+e.id+'"]'))||e.closest("label"))return;
  var n=e.getAttribute("placeholder")||e.getAttribute("title")||(e.tagName==="SELECT"&&e.options&&e.options[0]?String(e.options[0].text).replace(/\s*\(\d+\)\s*$/,""):"")||(e.type==="range"?"Slider":"");if(n)e.setAttribute("aria-label",n)});
 [].forEach.call(document.querySelectorAll("#globe canvas,#w canvas"),function(c){if(c.getAttribute("role"))return;c.setAttribute("role","img");c.setAttribute("aria-label","Interactive globe with the selected threat layers. Country scores, the news wire and layer lists beside it carry the same information as text.")})}
if(document.readyState==="loading")document.addEventListener("DOMContentLoaded",run);else run();
var n=0,t=setInterval(function(){name();if(++n>8)clearInterval(t)},1500);
}catch(_){}})();

/* an-search: inline header search with a dropdown */
(function(){var s=document.createElement("style");s.id="an-search";s.textContent=
"html .anav .an-sx{position:relative;display:flex;align-items:center;gap:6px;margin-left:auto;width:260px;max-width:40vw;height:36px;padding:0 10px;border-radius:10px;border:1px solid rgba(255,255,255,.14);background:rgba(255,255,255,.04);color:rgba(235,240,255,.7);transition:width .2s,border-color .2s}"+
"html .anav .an-sx.on,html .anav .an-sx:focus-within{width:380px;border-color:rgba(255,255,255,.4);color:#fff}"+
"html .anav .an-sx input{flex:1;min-width:0;border:0;outline:0;background:transparent;color:#fff;font:14px var(--a-sans,system-ui,sans-serif)}html .anav .an-sx input::placeholder{color:rgba(235,240,255,.5)}html .anav .an-sx input::-webkit-search-cancel-button{filter:invert(1)}"+
"html .anav .an-sx kbd{font:600 12px var(--a-mono,monospace);padding:1px 6px;border-radius:5px;border:1px solid rgba(255,255,255,.2);color:rgba(235,240,255,.6)}html .anav .an-sx:focus-within kbd{display:none}"+
"html .anav .an-sxd{position:absolute;top:calc(100% + 8px);right:0;width:min(560px,92vw);max-height:min(70vh,640px);overflow:auto;padding:6px;border-radius:14px;background:#161618;border:1px solid rgba(255,255,255,.18);box-shadow:0 24px 60px rgba(0,0,0,.6);z-index:80;text-align:left}"+
"#an-toast{position:fixed;left:50%;bottom:28px;transform:translate(-50%,20px);opacity:0;z-index:200;max-width:min(560px,92vw);padding:12px 16px;border-radius:12px;background:#fff;color:#050506;font:600 14px/1.4 var(--a-sans,system-ui);box-shadow:0 18px 50px rgba(0,0,0,.5);pointer-events:none;transition:opacity .2s,transform .2s}#an-toast.on{opacity:1;transform:translate(-50%,0)}@media (prefers-reduced-motion:reduce){#an-toast{transition:none}}"+
"html .anav .an-sxh{padding:10px 10px 4px;font:700 12px var(--a-sans,system-ui);letter-spacing:.1em;text-transform:uppercase;color:var(--a-iris,#7AA7E0)}"+
"html .anav .an-sxr{display:block;padding:8px 10px;border-radius:9px;color:#f2f4f8;text-decoration:none;font:500 14px/1.3 var(--a-sans,system-ui)}html .anav .an-sxr small{display:block;margin-top:2px;font-size:12px;font-weight:400;color:rgba(235,240,255,.6);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}"+
"html .anav .an-sxr span{display:block;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}html .anav .an-sxr.on{background:rgba(255,255,255,.09)}html .anav .an-sxe{padding:14px;color:rgba(235,240,255,.6);font-size:14px}"+
"@media (max-width:980px){html .anav .an-sx,html .anav .an-sx.on,html .anav .an-sx:focus-within{width:auto;flex:1;max-width:none;margin-left:8px}html .anav .an-sx kbd{display:none}html .anav .an-sxd{position:fixed;left:8px;right:8px;width:auto;top:calc(var(--an-h,64px) + 6px)}}";
document.head.appendChild(s)})();
