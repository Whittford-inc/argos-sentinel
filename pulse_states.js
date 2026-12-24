/* Pulse: loading, slow, empty and failed states, plus wall mode.
   Loading shows the shape of the page and the Argos eye; it never shows the word alone.
   A failed load says what failed and offers a way forward. No colours or sizes here: see pulse.css. */
(function () {
  "use strict";
  var box = document.getElementById("pz-state");
  var root = document.documentElement;
  var EYE = '<svg class="a-eye" viewBox="0 0 48 32" aria-hidden="true"><g class="lid"><path d="M3 16C9 6 16 2 24 2s15 4 21 14c-6 10-13 14-21 14S9 26 3 16Z" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linejoin="round"/></g><circle class="ring" cx="24" cy="16" r="7" fill="none" stroke="var(--a-iris)" stroke-width="1.5"/><circle cx="24" cy="16" r="7" fill="var(--a-iris)"/><circle cx="24" cy="16" r="2.8" fill="var(--a-ground)"/></svg>';
  function sk(n) { var h = ""; for (var i = 0; i < n; i++) h += '<i class="a-skel"></i>'; return h; }
  function show(cls, title, detail, fine, acts) {
    if (!box) return;
    box.className = "on " + (cls || "");
    box.setAttribute("role", cls === "err" ? "alert" : "status");
    box.innerHTML = '<div class="sk l" aria-hidden="true">' + sk(5) + '</div><div class="sk r" aria-hidden="true">' + sk(4) + '</div>' +
      '<div class="stage">' + EYE + '<p class="t">' + title + '</p>' + (detail ? '<p class="d">' + detail + "</p>" : "") +
      (fine ? '<p class="f">' + fine + "</p>" : "") + (acts ? '<div class="acts">' + acts + "</div>" : "") + "</div>";
  }
  function hide() { if (box) { box.className = ""; box.innerHTML = ""; } }

  var t0 = Date.now(), done = false;
  show("", "Getting the latest picture", "", "");
  var slow1 = setTimeout(function () { if (!done) show("", "Still fetching the summary", "This is taking longer than usual. The page will fill in as soon as the file arrives.", ""); }, 4000);
  var slow2 = setTimeout(function () { if (!done) show("", "Slow connection", "The summary has not arrived after 15 seconds. You can keep waiting or try again.", "", '<button type="button" class="pri" onclick="location.reload()">Try again</button>'); }, 15000);

  function fail(kind, code) {
    var title = "No live data right now", detail, fine = "";
    if (kind === "http" && code === 404) detail = "The summary file is not on this server yet. If you run Argos on your own computer, run update.bat (Windows) or ./update.sh, then reload.";
    else if (kind === "http") { detail = "The server answered, but not with the summary."; fine = "HTTP " + code + " for pulse_summary.json"; }
    else if (kind === "empty") detail = "The summary file arrived empty or unreadable. The next hourly refresh normally replaces it.";
    else detail = "Argos could not reach its summary file. Check your connection, then try again.";
    var last = ""; try { last = localStorage.getItem("pulse_last_good") || ""; } catch (e) {}
    if (last) fine = (fine ? fine + " · " : "") + "Last good data seen " + last.replace("T", " ").slice(0, 16) + " UTC";
    show("err", title, detail, fine,
      '<button type="button" class="pri" onclick="location.reload()">Try again</button><a href="system.html#v=status">Check feed status</a><a href="globe.html">Open the map</a>');
  }
  function diagnose() {
    fetch("pulse_summary.json", { cache: "no-store" }).then(function (r) {
      if (!r.ok) return fail("http", r.status);
      return r.text().then(function (t) { var j = null; try { j = JSON.parse(t); } catch (e) {} fail(j && (j.risk || j.lead || j.eyes) ? "net" : "empty"); });
    }).catch(function () { fail("net"); });
  }
  function settle(S) {
    done = true; clearTimeout(slow1); clearTimeout(slow2);
    if (!S) return diagnose();
    try { localStorage.setItem("pulse_last_good", new Date().toISOString()); } catch (e) {}
    /* leave the stage up until the first panel has something in it, then go */
    var n = 0, t = setInterval(function () {
      var l = document.getElementById("left");
      if ((l && l.children.length) || ++n > 40) { clearInterval(t); hide(); /* show the panels now; do not wait for the globe to draw */ if (l && l.children.length) { if (!window._seq) window._seq = []; document.body.classList.remove("pre"); } }
    }, 50);
  }
  if (window.PSP && window.PSP.then) window.PSP.then(settle, function () { settle(null); }); else settle(null);

  /* ---- display scale and wall mode ---- */
  var qs = new URLSearchParams(location.search);
  function wallOn() { return root.hasAttribute("data-wall"); }
  function scale() {
    var w = window.innerWidth, h = window.innerHeight, z = 1;
    if (w >= 2200) z = Math.min(w / 1920, h / 1000);
    if (wallOn()) z = Math.max(z, Math.min(w / 1600, h / 860));
    root.style.setProperty("--pz", String(Math.max(1, Math.min(3, Math.round(z * 100) / 100))));
  }
  function setWall(on, remember) {
    if (on) root.setAttribute("data-wall", ""); else root.removeAttribute("data-wall");
    if (remember) { try { localStorage.setItem("pulse_wall", on ? "1" : "0"); } catch (e) {} }
    scale(); if (window._stage) window._stage();
    if (on) window.scrollTo(0, 0);
    var wb = document.querySelector('[data-act="wall"]'); if (wb) wb.setAttribute("aria-pressed", on ? "true" : "false");
  }
  window.argosWall = function () { setWall(!wallOn(), true); };   /* the button in the globe controls */
  var pref = qs.get("wall"), saved = null; try { saved = localStorage.getItem("pulse_wall"); } catch (e) {}
  setWall(pref === "1" || (pref == null && saved === "1"), false);
  window.addEventListener("resize", scale);
  window.addEventListener("keydown", function (e) {
    if (e.ctrlKey || e.metaKey || e.altKey) return;
    var t = e.target && e.target.tagName; if (t === "INPUT" || t === "TEXTAREA" || t === "SELECT") return;
    if (e.key === "w" || e.key === "W") setWall(!wallOn(), true);
  });
  /* tell people the key exists, next to the other hints */
  document.addEventListener("DOMContentLoaded", function () {
    var h = document.querySelector(".help");
    if (h && !/wall display/.test(h.textContent)) h.insertAdjacentHTML("afterbegin", "<kbd>W</kbd> wall display &nbsp;");
  });
})();
