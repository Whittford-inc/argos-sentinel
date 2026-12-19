/* Extra views for a page. The page itself is the first view; each other view is another Argos page shown inline.
   Configure with <meta name="argos:views" content="This page label|Other label|other.html|Another label|another.html">.
   Does nothing when the page is itself shown as a view (av=1), so views never nest. */
(function () {
  if (/[?&]av=1/.test(location.search)) return;
  var m = document.querySelector('meta[name="argos:views"]'); if (!m) return;
  var p = m.content.split("|"), first = p.shift(), V = [];
  for (var i = 0; i + 1 < p.length; i += 2) V.push([p[i], p[i + 1]]);
  var main = document.querySelector("main"); if (!main || !V.length) return;
  var key = "v" + location.pathname.replace(/\W/g, "_");
  var wrap = document.createElement("div"); wrap.className = "av-body";
  var bar = document.createElement("div"); bar.className = "av-bar"; bar.setAttribute("role", "tablist");
  var kids = [].slice.call(main.childNodes), h1 = main.querySelector("h1");
  /* keep the page heading above the tabs */
  var cut = h1 ? kids.indexOf(h1) + 1 : 0;
  var head = kids.slice(0, cut), rest = kids.slice(cut);
  var pane0 = document.createElement("div"); rest.forEach(function (n) { pane0.appendChild(n); });
  var panes = [pane0], frames = [null];
  V.forEach(function (v) {
    var f = document.createElement("iframe"); f.title = v[0]; f.hidden = true; f.className = "av-fr"; f.dataset.src = v[1]; panes.push(f); frames.push(f);
  });
  var labels = [first].concat(V.map(function (v) { return v[0]; }));
  function show(i, pushHash) {
    panes.forEach(function (x, j) { x.hidden = j !== i; });
    [].forEach.call(bar.children, function (b, j) { b.setAttribute("aria-selected", String(j === i)); b.className = "av-t" + (j === i ? " on" : ""); });
    var f = frames[i]; if (f && !f.src) f.src = f.dataset.src + (/\?/.test(f.dataset.src) ? "&" : "?") + "embed=1&av=1";
    try { localStorage.setItem(key, String(i)); } catch (e) {}
    if (pushHash) try { history.replaceState(null, "", "#av=" + i); } catch (e) {}
  }
  labels.forEach(function (l, i) { var b = document.createElement("button"); b.type = "button"; b.setAttribute("role", "tab"); b.textContent = l; b.onclick = function () { show(i, true); }; bar.appendChild(b); });
  head.forEach(function (n) { wrap.appendChild(n); });
  wrap.appendChild(bar); panes.forEach(function (x) { wrap.appendChild(x); });
  main.insertBefore(wrap, main.firstChild);
  var css = document.createElement("style");
  css.textContent = ".av-bar{display:flex;flex-wrap:wrap;gap:8px;margin:12px 0 14px}.av-t{font:600 13px var(--font,system-ui);letter-spacing:.04em;text-transform:uppercase;padding:8px 14px;border-radius:999px;border:1px solid rgba(255,255,255,.2);background:transparent;color:inherit;cursor:pointer}.av-t.on{background:#fff;color:#050506;border-color:#fff}.av-fr{width:100%;height:80vh;border:0;border-radius:12px}";
  document.head.appendChild(css);
  var m2 = location.hash.match(/av=(\d+)/), start = m2 ? +m2[1] : 0; if (!(start >= 0 && start < panes.length)) start = 0;
  show(start, false);
})();
