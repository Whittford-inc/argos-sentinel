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
      _st.textContent = "header,.hd,.anav,#anav,.subnav,.tkw{display:none!important}body{padding-top:0!important}";
      (document.head || document.documentElement).appendChild(_st);
      return;
    }
    var _pg = (location.pathname.match(/([^\/]+)\.html$/) || [])[1];
    var _map = { "country-news": "news.html#v=country", "regional": "news.html#v=regional", "cities": "news.html#v=cities", "science": "news.html#v=science", "cyber-tags": "news.html#v=cyber", "labeled": "news.html?cat=Labeled", "legal": "news.html?cat=Legal", "status": "system.html#v=status", "coverage": "system.html#v=coverage", "feeds": "system.html#v=feeds", "datasets": "system.html#v=datasets", "report": "system.html#v=report", "about": "system.html#v=about", "brief": "today.html#v=brief", "whatsnew": "today.html#v=whatsnew", "alerts": "today.html#v=alerts", "hotsheet": "countries.html#v=hotsheet", "country-risk": "countries.html#v=risk", "relations": "countries.html#v=relations", "vulns": "cyber.html#v=vulns", "ransomware": "cyber.html#v=ransomware", "lookup": "cyber.html#v=lookup", "actors": "cyber.html#v=actors", "shipping": "maplayers.html#v=shipping", "grid": "maplayers.html#v=grid", "cameras": "maplayers.html#v=cameras", "traffic-cams": "maplayers.html#v=trafficcams", "stories": "research.html#v=stories", "blog": "research.html#v=blog", "blog-artex-december-2026": "research.html#v=artex", "dossier": "research.html#v=dossier", "candidates": "research.html#v=candidates", "datalab": "analysis.html#v=datalab", "graph": "analysis.html#v=graph" };
    if (_pg && _map[_pg]) {
      var _h = location.hash ? location.hash.slice(1) : "";
      location.replace(_map[_pg] + (_h && _map[_pg].indexOf("#v=") > -1 ? "&h=" + encodeURIComponent(_h) : ""));
      return;
    }
  } catch (e) {}
  /* Explore-in-Data-Lab button (selection or Alt+click) */
  try { if (!window.__argosSnd2 && !/pulse\.html$/i.test(location.pathname)) { var _q = document.createElement("script"); _q.src = "argos_sounds.js"; _q.defer = true; (document.head || document.documentElement).appendChild(_q); } } catch (e) {}
  try { var _s = document.createElement("script"); _s.src = "datalab_link.js"; _s.defer = true; (document.head || document.documentElement).appendChild(_s); } catch (e) {}

  /* [href, label, one-line description, extra search words] */
  var GROUPS = [
    { label: "Home", href: "pulse.html", kw: "start pulse landing situation room" },
    { label: "Map", items: [
      ["globe.html", "Globe", "Satellites, flights, infrastructure, ships and more on one map", "globe layers satellites flights infrastructure ships shipping power grid plants cameras bases cables nuclear"],
      ["maplayers.html#v=shipping", "Shipping", "Ports, routes and vessel traffic", "ships ports vessels"],
      ["maplayers.html#v=grid", "Power grid", "Plants, lines and substations", "power electricity plants"],
      ["maplayers.html#v=cameras", "Cameras", "Public camera feeds", "webcams"],
      ["maplayers.html#v=trafficcams", "Traffic cameras", "Public traffic camera feeds", "roads traffic"]
    ] },
    { label: "News", items: [
      ["news.html", "All news", "One scored feed for every category, including legal and machine-labeled articles", "headlines feed legal regulatory labeled tags tone topic"],
      ["today.html#v=brief", "Daily brief", "One-page executive summary to read or print", "executive summary print"],
      ["research.html#v=stories", "Threat stories", "In-depth, sourced write-ups", "reports analysis"],
      ["research.html#v=blog", "Blog", "Longer posts and analysis from Argos Sentinel", "articles writing posts analysis"],
      ["today.html#v=whatsnew", "What's new", "Changes since your last visit", "latest recent"],
      ["news.html#data", "Download data", "CSV or JSON of any view", "export csv json"]
    ] },
    { label: "Cyber", items: [
      ["cyber.html#v=vulns", "Exploited vulnerabilities", "CISA KEV with exploit-likelihood scores", "cve kev epss ransomware"],
      ["cyber.html#v=ransomware", "Ransomware", "Claims by group, country and sector; SEC 8-K filings", "leak site groups victims 8-K"],
      ["cyber.html#v=lookup", "Indicator lookup", "Check an IP, domain or CVE against every feed", "ioc ip domain cve search threat"],
      ["cyber.html#v=actors", "Threat actors", "Groups, aliases, software and techniques", "mitre attack apt"]
    ] },
    { label: "World", items: [
      ["conflicts.html", "Conflicts", "Events, regions and timelines", "war strikes drones acled"],
      ["countries.html#v=hotsheet", "Country hot sheets", "What is going on and why it matters, per country", "summary brief country dossier"],
      ["countries.html#v=relations", "Country relations", "How countries treat each other over time", "sentiment tone gdelt diplomacy"],
      ["countries.html#v=risk", "Country risk", "Cyber and physical risk index", "score forecast"],
      ["news.html#v=country", "News by country", "Headlines for each country", "region"],
      ["news.html#v=cyber", "Cyber news tags", "Recent news headlines sorted into cyber topics by a small local model (machine labels)", "llm tagging incidents ransomware breach gdelt"],
      ["news.html#v=science", "Science news", "Headlines from NASA, Nature, Science, Quanta and more", "research space physics biology"],
      ["news.html#v=regional", "Local news", "States, provinces, counties and districts in 35 countries", "regional state county local province district"],
      ["news.html#v=cities", "Cities", "Where a country's news comes from", "map location"],
      ["markets.html", "Markets", "Volatility, yield curve and cross-asset panels", "stocks economy stress trade exports partners"]
    ] },
    { label: "Research", items: [
      ["research.html#v=stories", "Stories", "Sourced write-ups", "reports analysis"],
      ["research.html#v=candidates", "Story candidates", "Flagged by the hourly detector, not yet written up", "detector unwritten new"],
      ["research.html#v=dossier", "Dossier", "Everything Argos holds on any threat, actor, CVE or topic", "profile rundown context lookup"]
    ], kw: "dossier threat topic actor profile rundown context" , kw: "dossier threat topic actor profile rundown context" },
    { label: "Link graph", href: "analysis.html#v=graph", kw: "entities links relations network connections who named together" },
    { label: "Honeypot", href: "honeypot.html", kw: "honeypot sensor trap attackers ai agents malware canary own data" },
    { label: "Data Lab", href: "analysis.html#v=datalab", kw: "trends shifts overlays forecast predict correlation analysis statistics search" },
    { label: "Alerts", href: "today.html#v=alerts", badge: 1, kw: "surge burst watchlist notify" },
    { label: "System", items: [
      ["system.html#v=status", "Status", "Last update, failures and self-test", "health run"],
      ["system.html#v=coverage", "Source coverage", "What was queried, skipped and how fresh", "sources ledger"],
      ["system.html#v=datasets", "Datasets", "Open threat datasets ingested as summaries", "telemetry honeypot malware phishing pcap kdd"],
      ["system.html#v=feeds", "Feed scorecard", "Every feed scored, with the requirement it answers", "feeds score collection requirements register quality"],
      ["system.html#v=report", "Report an issue", "Tell us about a bug, wrong data or a bad link (opens a GitHub issue)", "bug feedback problem error wrong broken contact github"],
      ["system.html#v=about", "About and sources", "What it is, credits and licenses", "credits license help"]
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
    '.anav .an-m{position:absolute;top:calc(100% + 6px);left:0;min-width:288px;padding:6px;border-radius:16px;background:var(--card,#1c1c1e);border:.5px solid var(--sep,rgba(255,255,255,.14));box-shadow:0 14px 44px rgba(0,0,0,.38);display:none;z-index:60}' +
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
    '.anav .an-bd{min-width:18px;height:18px;padding:0 5px;border-radius:9px;background:#FF9F0A;color:#000;font:700 11px/18px var(--font,system-ui,sans-serif);text-align:center}' +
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
    var mb = el("button", "an-mb", '<svg width="16" height="16" viewBox="0 0 16 16" aria-hidden="true"><path d="M2 4h12M2 8h12M2 12h12" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/></svg>Menu');
    mb.type = "button";
    mb.setAttribute("aria-expanded", "false");
    mb.setAttribute("aria-controls", "anav-list");
    var list = el("div", "an-ml");
    list.id = "anav-list";
    GROUPS.forEach(function (g, gi) {
      if (g.href) {
        var a = el("a", "an-t", esc(g.label));
        a.href = g.href;
        a.setAttribute("data-href", g.href);
        if (g.badge) a.setAttribute("data-badge", "1");
        list.appendChild(a);
        return;
      }
      var box = el("div", "an-g");
      box.setAttribute("data-g", gi);
      var b = el("button", "an-t", esc(g.label) + '<i class="an-car" aria-hidden="true"></i>');
      b.type = "button";
      b.setAttribute("aria-haspopup", "menu");
      b.setAttribute("aria-expanded", "false");
      var m = el("div", "an-m");
      m.setAttribute("role", "menu");
      m.setAttribute("aria-label", g.label);
      g.items.forEach(function (it) {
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
    var qs = el("button", "an-qs", '<svg width="17" height="17" viewBox="0 0 20 20" aria-hidden="true"><circle cx="9" cy="9" r="6" fill="none" stroke="currentColor" stroke-width="1.8"/><path d="M13.5 13.5L18 18" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/></svg>');
    qs.type = "button";
    qs.setAttribute("aria-label", "Jump to a page (press / or Ctrl+K)");
    qs.title = "Jump to a page ( / )";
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
    ["shipping.html", "Ship traffic view", "Detail view of the shipping layer", "vessels ais ports chokepoints"],
    ["grid.html", "Power grid explorer", "Open grid catalogues (also a button on the map)", "electricity energy"],
    ["cameras.html", "Camera catalogue", "Camera clusters and military sites", "alpr bases"],
    ["traffic-cams.html", "Live traffic cameras", "US state DOT cameras", "webcams"]
  ];
  function flat() {
    var out = DETAIL.map(function (d) { return [d[0], d[1], "Map detail", d[2] + " " + d[3]]; });
    GROUPS.forEach(function (g) {
      if (g.href) out.push([g.href, g.label, "", g.kw || ""]);
      else g.items.forEach(function (it) { out.push([it[0], it[1], g.label, (it[2] || "") + " " + (it[3] || "")]); });
    });
    return out;
  }
  function closeQ() { Q.classList.remove("on"); var p = Q.prev; Q.prev = null; if (p && p.focus && document.contains(p)) p.focus(); }
  function quick() {
    if (!Q) {
      Q = el("div", "anav-q");
      Q.innerHTML = '<div class="bx" role="dialog" aria-modal="true" aria-label="Jump to a page"><input type="text" placeholder="Jump to a page" aria-label="Jump to a page" autocomplete="off" spellcheck="false"><ul role="listbox"></ul><div class="ft">Enter to open, arrows to move, Esc to close</div></div>';
      document.body.appendChild(Q);
      var inp = Q.querySelector("input"), ul = Q.querySelector("ul"), all = flat(), cur = 0, shown = [];
      var draw = function () {
        var q = inp.value.toLowerCase().split(/\s+/).filter(Boolean);
        shown = all.filter(function (r) { var hay = (r[1] + " " + r[2] + " " + r[3]).toLowerCase(); return q.every(function (w) { return hay.indexOf(w) > -1; }); }).map(function (r, i) { var l = r[1].toLowerCase(); return [q.length && q.every(function (w) { return l.indexOf(w) === 0; }) ? 0 : q.length && q.every(function (w) { return l.indexOf(w) > -1; }) ? 1 : 2, i, r]; }).sort(function (a, b) { return a[0] - b[0] || a[1] - b[1]; }).map(function (x) { return x[2]; }).slice(0, 12);
        var raw = inp.value.trim();
        if (raw) shown.push(["datalab.html#q=" + encodeURIComponent(raw), "Search all data for \u201c" + raw + "\u201d", "Data Lab", ""]);
        if (cur >= shown.length) cur = 0;
        ul.innerHTML = shown.map(function (r, i) { return '<li><a href="' + esc(r[0]) + '" class="' + (i === cur ? "on" : "") + '"><span>' + esc(r[1]) + '</span><small>' + esc(r[2]) + '</small></a></li>'; }).join("") || '<li style="padding:14px 12px;color:var(--label2,#a1a1a6)">No matching page</li>';
      };
      inp.addEventListener("input", function () { cur = 0; draw(); });
      inp.addEventListener("keydown", function (e) {
        if (e.key === "ArrowDown") { e.preventDefault(); cur = Math.min(cur + 1, shown.length - 1); draw(); }
        else if (e.key === "ArrowUp") { e.preventDefault(); cur = Math.max(cur - 1, 0); draw(); }
        else if (e.key === "Enter" && shown[cur]) { e.preventDefault(); location.href = shown[cur][0]; }
        else if (e.key === "Escape") { e.preventDefault(); closeQ(); }
      });
      Q.addEventListener("mousedown", function (e) { if (e.target === Q) closeQ(); });
      Q.draw = draw;
    }
    Q.prev = document.activeElement;
    Q.querySelector("input").value = "";
    Q.draw();
    Q.classList.add("on");
    Q.querySelector("input").focus();
  }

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
    if (window.__argosRpt || base === "" || /^(pulse|index|report)\.html$/i.test(base)) return;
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
    if (document.body) add(); else document.addEventListener("DOMContentLoaded", add);
  } catch (e) {}
})();
/* Machine-label tags next to headlines that have a label (see build_labels_feed.py). Loads on every page; does nothing when no headline matches. */
(function(){try{if(window.__argosLabelsLoaded)return;window.__argosLabelsLoaded=1;var x=document.createElement("script");x.src="labels_chips.js?v=1";x.async=true;document.head.appendChild(x)}catch(e){}})();
/* News page: every machine-labeled article per country, loaded on demand (see build_labels_all.py, labels_all.js). Only runs on country-news.html. */
(function(){try{if(window.__argosAllLoaded||!/country-news\.html$/i.test(location.pathname))return;window.__argosAllLoaded=1;var x=document.createElement("script");x.src="labels_all.js?v=2";x.async=true;document.head.appendChild(x)}catch(e){}})();
