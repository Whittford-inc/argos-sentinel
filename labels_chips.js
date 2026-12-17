/* Adds small machine-label tags (topic, relation, tone) after headlines whose link has a label in labels_feed.json. No-op when nothing matches. */
(function(){
if(window.__argosLabels)return;window.__argosLabels=1;var M=null,busy=0;
function key(h){return String(h||"").split("://").pop().replace(/\/+$/,"")}
function nm(s){return String(s||"").replace(/_/g," ")}
function chips(l){var t=l[2];var s=document.createElement("span");s.className="argos-lbl";s.setAttribute("data-lbl","1");
 s.title="Machine labels (may be wrong): topic, relation, tone -5 to +5, model confidence "+l[3];
 s.style.cssText="display:inline-block;margin-left:6px;padding:1px 6px;border-radius:var(--a-r-s,6px);background:var(--a-wash,rgba(127,127,127,.2));color:var(--a-ink-2,inherit);font:500 11px var(--a-mono,system-ui,sans-serif);white-space:nowrap;vertical-align:baseline";
 s.textContent=nm(l[0])+(l[1]?" · "+nm(l[1]):"")+" · tone "+(t>0?"+":"")+t;return s}
function run(){if(!M||busy)return;busy=1;try{var a=document.querySelectorAll("a[href^='http']");for(var i=0;i<a.length;i++){var e=a[i];if(e.getAttribute("data-lbl-done"))continue;e.setAttribute("data-lbl-done","1");
 var l=M[key(e.getAttribute("href"))];if(l&&e.parentNode)e.parentNode.insertBefore(chips(l),e.nextSibling)}}catch(x){}busy=0}
fetch("labels_feed.json").then(function(r){return r.ok?r.json():null}).then(function(j){
 if(!j||!j.m||!Object.keys(j.m).length)return;M=j.m;run();var t=0;new MutationObserver(function(){clearTimeout(t);t=setTimeout(run,300)}).observe(document.body,{childList:true,subtree:true})}).catch(function(){})
})();
