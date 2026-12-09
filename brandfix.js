/* Brand: the eye replaces the O in ARGOS, as on the other pages. Injected by update_map_news.py. */
(function(){
var EYE='<svg viewBox="0 5 32 22" aria-hidden="true" style="width:1.1em;height:.78em;vertical-align:-.04em;margin:0 .03em;overflow:visible"><path d="M2 16C6 9 11 6 16 6s10 3 14 10c-4 7-9 10-14 10S6 23 2 16Z" fill="none" stroke="currentColor" stroke-width="3.4" stroke-linejoin="round"/><circle cx="16" cy="16" r="5.8" fill="#0A84FF"/><circle cx="16" cy="16" r="2.3" fill="#08090C"/></svg>';
function fix(){var h=document.querySelector("header.hd");if(!h||h.getAttribute("data-brand"))return;var t=h.querySelector("h1");if(!t||!/Argos/i.test(t.textContent))return;
h.setAttribute("data-brand","1");var s=h.querySelector("svg");if(s&&s.parentElement===h)s.style.display="none";
t.setAttribute("aria-label","Argos Sentinel");t.innerHTML='<span aria-hidden="true">Arg'+EYE+'s</span> <span aria-hidden="true" style="font-weight:400;color:#a1a1aa">Sentinel</span>'}
function start(){new MutationObserver(fix).observe(document.getElementById("root")||document.body,{childList:true,subtree:true});fix()}
if(document.readyState==="loading")document.addEventListener("DOMContentLoaded",start);else start();
})();
