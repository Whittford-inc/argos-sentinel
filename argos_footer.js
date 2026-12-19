/* Shared site footer: replaces the one-line sign-off with a four-column footer. Links only, no data fetched. */
(function(){
 if(window.top!==window||document.querySelector(".pro-foot")||document.documentElement.hasAttribute("data-nofoot"))return;
 var old=document.querySelector("footer.foot");
 var f=document.createElement("footer");f.className="pro-foot";
 f.innerHTML='<div class="pf-in"><div><b>Argos Sentinel</b><p>An open-source threat-intelligence workspace, built from public signals and named for Argos Panoptes, the watchman with a hundred eyes.</p></div>'
 +'<div><b>Explore</b><a href="pulse.html">Pulse</a><a href="datalab.html">Data Lab</a><a href="globe.html">Map</a><a href="news.html">News</a><a href="alerts.html">Alerts</a></div>'
 +'<div><b>Tools</b><a href="lookup.html">Indicator lookup</a><a href="analyze.html">Malware and script analyzer</a><a href="honeypot.html">Honeypot</a><a href="export.html">Export</a></div>'
 +'<div><b>About</b><a href="about.html">About</a><a href="feeds.html">Data sources</a><a href="status.html">Status</a><a href="legal.html">Legal and licences</a><a href="report.html">Report an issue</a></div></div>'
 +'<div class="pf-base"><span>Apache-2.0. Third-party data keeps its own licence.</span><span>Findings are leads to verify, not proof.</span></div>';
 if(old)old.replaceWith(f);else document.body.appendChild(f);
})();
