/* Page header: the Data Lab hero (eyebrow, big title, arc) on every page except Pulse and Map.
   Pages keep their own <h1> and intro line; this wraps them. Tab rows get the same underline style. */
(function () {
  if (window.__argosHero) return; window.__argosHero = 1;
  var page = (location.pathname.match(/([^\/]+)\.html$/) || [, "index"])[1];
  /* Every page except Pulse and Map uses the Data Lab's full-window width. */
  if (!/^(pulse|globe)$/.test(page)) {
    var wd = document.createElement("style"); wd.id = "argos-width";
    var emb = self !== top || /[?&]embed=1/.test(location.search);
    wd.textContent = "html body main{max-width:none!important;width:100%!important;box-sizing:border-box!important;margin-left:0!important;margin-right:0!important" +
      (emb ? "}" : ";padding-left:16px!important;padding-right:16px!important}");
    /* Numbers line up in columns: tabular figures in tables, counts, KPIs and stats. Prose keeps proportional figures. */
    wd.textContent += ".n,.num,.kp .n,.kpi .n,.stat b,.count,.cnt,.row>span:last-child,.aw-num{font-variant-numeric:tabular-nums lining-nums}";   /* numbers only: tabular figures widen punctuation in prose */
    (document.head || document.documentElement).appendChild(wd);
  }
  if (/^(pulse|globe|index)$/.test(page) || self !== top || /[?&]embed=1/.test(location.search)) return;
  var css = document.createElement("style"); css.id = "argos-hero";
  css.textContent =
    "#vtabs,.av-bar,.an-tabs,.dh-jump{display:flex!important;flex-wrap:wrap;gap:4px 28px!important;margin:6px 0 18px!important;padding:0!important;border-bottom:1px solid var(--a-line,rgba(255,255,255,.11));background:none!important}" +
    "#vtabs button,.av-bar .av-t,.an-tabs button,.dh-jump a{background:none!important;border:0!important;border-bottom:2px solid transparent!important;border-radius:0!important;padding:12px 2px!important;min-height:46px;font:600 13px var(--a-sans,system-ui)!important;letter-spacing:.09em;text-transform:uppercase;color:var(--a-ink-2,#BABAC0)!important;cursor:pointer;box-shadow:none!important;text-decoration:none}" +
    "#vtabs button:hover,.av-bar .av-t:hover,.an-tabs button:hover,.dh-jump a:hover{color:#fff!important}" +
    "#vtabs button[aria-pressed=true],.av-bar .av-t.on,.an-tabs button[aria-selected=true]{color:#fff!important;border-bottom-color:var(--a-iris,#7AA7E0)!important}" +
    ".dh-jump{position:static!important}" +
    /* compact header on working pages: the tool, table or form shows on first load */
    ".pro-hero.pro-slim{padding:26px 28px 22px!important;margin:10px 0 8px!important;border-radius:14px!important}" +
    ".pro-hero.pro-slim::before{width:46%!important;right:-8%!important;top:-210%!important;opacity:.75}" +
    ".pro-hero.pro-slim h1{font-size:clamp(28px,2.8vw,44px)!important;line-height:1.05!important;margin:0 0 6px!important}" +
    ".pro-hero.pro-slim .pro-eyebrow{margin-bottom:8px!important}" +
    ".pro-hero.pro-slim p{font-size:15px!important;line-height:1.5!important;max-width:68ch!important;margin:0!important}" +
    "@media(max-width:700px){.pro-hero.pro-slim{padding:20px 18px 18px!important}}";
  document.head.appendChild(css);
  function eyebrow() {
    var links = document.querySelectorAll(".anav .an-i[data-href]");
    for (var i = 0; i < links.length; i++) {
      var h = links[i].getAttribute("data-href").split(/[?#]/)[0];
      if (h === page + ".html") {
        var p = links[i].previousElementSibling;
        while (p && !p.classList.contains("an-sh")) p = p.previousElementSibling;
        if (p) return p.textContent;
        var g = links[i].closest(".an-g"), b = g && g.querySelector(".an-t");
        if (b) return b.textContent.trim();
      }
    }
    var top = document.querySelector('.anav a.an-t[aria-current], .anav .an-g.an-cur > .an-t');
    return top ? top.textContent.trim() : "Argos Sentinel";
  }
  function build() {
    if (document.querySelector(".pro-hero")) return true;
    var main = document.querySelector("main"); if (!main) return false;
    var h1 = main.querySelector("h1"); if (!h1 || !h1.textContent.trim()) return false;
    var hero = document.createElement("div"); hero.className = "pro-hero";   /* every page gets the full header (Pulse and Map have none) */
    var inn = document.createElement("div"); inn.className = "pro-in"; hero.appendChild(inn);
    var eb = document.createElement("p"); eb.className = "pro-eyebrow"; eb.textContent = eyebrow(); inn.appendChild(eb);
    h1.parentNode.insertBefore(hero, h1);
    h1.removeAttribute("style"); inn.appendChild(h1);
    var nx = hero.nextElementSibling;
    if (nx && nx.tagName === "P" && nx.textContent.trim().length < 420 && !nx.querySelector("input,button,select")) inn.appendChild(nx);
    return true;
  }
  /* The page header's artwork runs up behind the floating menu bar to the top of the window. */
  var base = null;
  function bleed() {
    var hero = document.querySelector("main > .pro-hero"), bar = document.querySelector("body > header");
    if (!hero || !bar || self !== top || /[?&]embed=1/.test(location.search)) return;
    var prev = hero.previousElementSibling;
    while (prev) { if (prev.getBoundingClientRect().height > 0) return; prev = prev.previousElementSibling; }
    if (!base) { var cs = getComputedStyle(hero); base = { m: parseFloat(cs.marginTop) || 0, p: parseFloat(cs.paddingTop) || 0 }; }
    hero.style.removeProperty("margin-top"); hero.style.removeProperty("padding-top");
    var off = hero.getBoundingClientRect().top + (window.scrollY || 0);
    if (off <= 0) return;
    hero.style.setProperty("margin-top", (base.m - off) + "px", "important");
    hero.style.setProperty("padding-top", (base.p + off) + "px", "important");
    hero.classList.add("pro-bleed");
  }
  var bs = document.createElement("style");
  bs.textContent = ".pro-hero.pro-bleed{border-top:0!important;border-top-left-radius:0!important;border-top-right-radius:0!important;position:relative;z-index:0}";
  document.head.appendChild(bs);
  var rt; addEventListener("resize", function () { clearTimeout(rt); rt = setTimeout(bleed, 120); });

  /* Header artwork: starfield, an orbit with a slow satellite, a breathing atmosphere glow, silver title, live dot. */
  var fxCss = document.createElement("style"); fxCss.id = "pro-fx-css";
  fxCss.textContent =
    ".pro-hero{container-type:inline-size;isolation:isolate}" +
    ".pro-fx{position:absolute;inset:0;pointer-events:none;z-index:-1;overflow:hidden;border-radius:inherit}" +
    ".pro-stars{position:absolute;inset:0;opacity:.8;" +
      "background-image:radial-gradient(1px 1px at 12px 18px,rgba(255,255,255,.85),transparent 70%),radial-gradient(1px 1px at 96px 64px,rgba(210,225,255,.7),transparent 70%),radial-gradient(1.5px 1.5px at 170px 30px,rgba(255,255,255,.9),transparent 70%),radial-gradient(1px 1px at 230px 120px,rgba(190,210,255,.6),transparent 70%),radial-gradient(1px 1px at 58px 140px,rgba(255,255,255,.6),transparent 70%),radial-gradient(1.2px 1.2px at 300px 80px,rgba(255,255,255,.75),transparent 70%);" +
      "background-size:240px 130px;-webkit-mask-image:linear-gradient(90deg,transparent 0,transparent 16%,#000 36%);mask-image:linear-gradient(90deg,transparent 0,transparent 16%,#000 36%)}" +
    ".pro-stars.b{opacity:.55;background-size:380px 190px;background-position:120px 40px}" +
    ".pro-glow{position:absolute;right:-4cqw;top:-30%;width:70cqw;height:120%;background:radial-gradient(closest-side,rgba(122,167,224,.16),rgba(122,167,224,0) 70%);filter:blur(10px);opacity:.7}" +
    ".pro-orbit{position:absolute;right:-17cqw;top:calc(-120% - 5cqw);width:88cqw;aspect-ratio:1;border-radius:50%;border:1px solid rgba(150,185,235,.26)}" +
    ".pro-hero.pro-slim .pro-orbit{right:-13cqw;top:calc(-210% - 4cqw);width:54cqw}" +
    ".pro-orbit b{position:absolute;left:50%;bottom:-3px;width:5px;height:5px;margin-left:-2.5px;border-radius:50%;background:#DCE8FF;box-shadow:0 0 8px 2px rgba(160,195,255,.85),0 0 22px 6px rgba(122,167,224,.35)}" +
    ".pro-hero h1{background:linear-gradient(180deg,#FFFFFF 35%,#B7C7DF 100%);-webkit-background-clip:text;background-clip:text;-webkit-text-fill-color:transparent}" +
    ".pro-eyebrow::after{content:'';width:6px;height:6px;margin-left:2px;border-radius:50%;background:#7AA7E0;box-shadow:0 0 0 0 rgba(122,167,224,.6)}" +
    "@media (prefers-reduced-motion:no-preference){" +
      ".pro-stars{animation:proTw 7s ease-in-out infinite alternate}.pro-stars.b{animation-duration:11s;animation-delay:-3s}" +
      ".pro-orbit{transform:rotate(var(--a0,100deg))}.pro-orbit.go{animation:proOrb 24s cubic-bezier(.45,0,.55,1) infinite}" +
      ".pro-glow{animation:proGl 9s ease-in-out infinite alternate}" +
      ".pro-eyebrow::after{animation:proPu 2.6s ease-out infinite}" +
      "@keyframes proTw{from{opacity:.45}to{opacity:.9}}" +
      "@keyframes proOrb{0%{transform:rotate(var(--a0))}100%{transform:rotate(var(--a1))}}" + ".pro-orbit.go b{animation:proSat 24s linear infinite}@keyframes proSat{0%{opacity:0}10%{opacity:1}86%{opacity:1}96%,100%{opacity:0}}" +
      "@keyframes proGl{from{opacity:.45}to{opacity:.85}}" +
      "@keyframes proPu{0%{box-shadow:0 0 0 0 rgba(122,167,224,.55)}70%{box-shadow:0 0 0 8px rgba(122,167,224,0)}100%{box-shadow:0 0 0 0 rgba(122,167,224,0)}}" +
    "}" +
    "@media (max-width:700px){.pro-orbit{display:none}}";
  document.head.appendChild(fxCss);
  function fx() {
    [].forEach.call(document.querySelectorAll(".pro-hero"), function (h) {
      if (h.querySelector(":scope > .pro-fx")) return;
      var d = document.createElement("div"); d.className = "pro-fx"; d.setAttribute("aria-hidden", "true");
      d.innerHTML = '<i class="pro-stars"></i><i class="pro-stars b"></i><i class="pro-glow"></i><i class="pro-orbit"><b></b></i>';
      h.insertBefore(d, h.firstChild);
    });
    orbitArc();
  }
  /* The satellite rises along the part of its orbit that is inside the header (worked out from the header's size). */
  function orbitArc() {
    [].forEach.call(document.querySelectorAll(".pro-hero"), function (h) {
      var o = h.querySelector(".pro-orbit"); if (!o) return;
      var cs = getComputedStyle(o), w = parseFloat(cs.width), right = parseFloat(cs.right), top = parseFloat(cs.top);
      var W = h.clientWidth, H = h.clientHeight; if (!isFinite(w) || !isFinite(right) || !isFinite(top) || !w || !W || !H || cs.display === "none") { o.classList.remove("go"); return; }
      var r = w / 2, cx = W - right - r, cy = top + r;
      function ang(y) { var dy = y - cy; if (Math.abs(dy) > r) return null; var x = cx - Math.sqrt(r * r - dy * dy); if (x < W * 0.3 || x > W - 10) return null; var a = Math.atan2(dy, x - cx) * 180 / Math.PI; if (a < 0) a += 360; return a - 90; }
      var a0 = null, a1 = null, y;
      for (y = H - 14; y > 14 && a0 === null; y -= 4) a0 = ang(y);
      for (y = 14; y < H - 14 && a1 === null; y += 4) a1 = ang(y);
      if (a0 === null || a1 === null || Math.abs(a1 - a0) < 2) { o.classList.remove("go"); return; }
      o.style.setProperty("--a0", a0.toFixed(2) + "deg"); o.style.setProperty("--a1", a1.toFixed(2) + "deg"); o.classList.add("go");
    });
  }
  var ot; addEventListener("resize", function () { clearTimeout(ot); ot = setTimeout(orbitArc, 200); });
  function go() { if (build()) { fx(); bleed(); setTimeout(function () { bleed(); orbitArc(); }, 400); } else { var n = 0, t = setInterval(function () { if (build()) { clearInterval(t); fx(); bleed(); setTimeout(function () { bleed(); orbitArc(); }, 400); } else if (++n > 20) clearInterval(t); }, 150); } }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", go); else go();
})();
