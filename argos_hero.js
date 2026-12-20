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
    var hero = document.createElement("div"); hero.className = "pro-hero" + (/^(today|datalab|about)$/.test(page) ? "" : " pro-slim");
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
  function go() { if (build()) { bleed(); setTimeout(bleed, 400); } else { var n = 0, t = setInterval(function () { if (build()) { clearInterval(t); bleed(); setTimeout(bleed, 400); } else if (++n > 20) clearInterval(t); }, 150); } }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", go); else go();
})();
