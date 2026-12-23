/* Data health: one page. status.html is the shell; the feed scorecard (feeds.html) and the
   coverage ledger (coverage.html) are pulled in below it as sections. Those two pages are
   still rebuilt by their own scripts every run, so this only arranges, it never duplicates data. */
(function () {
  var main = document.querySelector("main"); if (!main) return;
  var h1 = main.querySelector("h1"); if (h1) h1.textContent = "Data health";
  var jump = document.createElement("nav"); jump.className = "dh-jump"; jump.setAttribute("aria-label", "On this page");
  jump.innerHTML = '<a href="#dh-run">Run status</a><a href="#dh-sources">Sources</a><a href="#dh-coverage">Coverage</a>';
  var anchor = main.querySelector("#sub"); (anchor || h1).insertAdjacentElement("afterend", jump);
  var top = document.createElement("span"); top.id = "dh-run"; jump.insertAdjacentElement("afterend", top);
  var css = document.createElement("style");
  css.textContent = ".dh-jump{display:flex;gap:8px;flex-wrap:wrap;margin:10px 0 18px;position:sticky;top:84px;z-index:4}" +
    ".dh-jump a{font:600 12px var(--a-sans,system-ui);letter-spacing:.06em;text-transform:uppercase;padding:7px 12px;border-radius:999px;border:1px solid rgba(255,255,255,.2);color:inherit;text-decoration:none;background:rgba(13,13,15,.9)}" +
    ".dh-jump a:hover{border-color:#fff}.dh-sec{margin-top:44px;scroll-margin-top:130px}.dh-sec>h2.dh-h{font:700 24px var(--a-sans,system-ui);letter-spacing:-.01em;margin:0 0 6px;text-transform:none}" +
    ".dh-sec .fsx-wrap,.dh-sec main{max-width:none!important;margin:0!important;padding:0!important}.dh-sec h1{display:none}.dh-sec footer{display:none}";
  document.head.appendChild(css);
  var foot = main.querySelector("footer");
  function section(id, title, url) {
    var sec = document.createElement("section"); sec.className = "dh-sec"; sec.id = id;
    sec.innerHTML = '<h2 class="dh-h">' + title + '</h2><p class="m">Loading…</p>';
    if (foot) main.insertBefore(sec, foot); else main.appendChild(sec);
    return fetch(url, { cache: "no-store" }).then(function (r) { return r.ok ? r.text() : Promise.reject(r.status); }).then(function (html) {
      var d = new DOMParser().parseFromString(html, "text/html");
      [].forEach.call(d.querySelectorAll("style"), function (s) { var n = document.createElement("style"); n.textContent = s.textContent; document.head.appendChild(n); });
      var body = d.querySelector(".fsx-wrap") || d.querySelector("main") || d.body;
      [].forEach.call(body.querySelectorAll("h1,footer"), function (x) { x.remove(); });
      var scripts = [].map.call(d.body.querySelectorAll("script:not([src])"), function (s) { var t = s.textContent; s.remove(); return t; });
      sec.innerHTML = '<h2 class="dh-h">' + title + "</h2>"; sec.appendChild(document.importNode(body, true));
      scripts.forEach(function (t) { try { new Function(t)(); } catch (e) { console.warn("health section script", e); } });
    }).catch(function () { sec.innerHTML = '<h2 class="dh-h">' + title + '</h2><p class="m">Could not load <a href="' + url + '">' + url + "</a>.</p>"; });
  }
  Promise.all([section("dh-sources", "Sources: every feed scored", "feeds.html"), section("dh-coverage", "Coverage: what was queried, skipped and how fresh", "coverage.html")]).then(function () {
    var h = (location.hash || "").replace(/^#/, ""), m = { sources: "dh-sources", feeds: "dh-sources", coverage: "dh-coverage", status: "dh-run" }[h] || (document.getElementById(h) ? h : "");
    if (m) setTimeout(function () { var t = document.getElementById(m); if (t) t.scrollIntoView(); }, 60);
  });
})();
