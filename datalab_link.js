/* Argos Sentinel: "Explore in Data Lab" button. Select any text on any page (a name, IP, CVE, country, actor,
   satellite...) and a button appears that opens Data Lab with that text searched. Alt+click (Option+click) on
   a card, row or link does the same with its title. Loaded by argos_nav.js. No network use. */
(function(){
if(window.__argosLab)return;window.__argosLab=1;var HERE=/datalab\.html/.test(location.pathname);
var b,tm,cur="";
function clean(s){s=String(s||"").replace(/\s+/g," ").replace(/^[\s"'“”‘’(\[{<.,;:!?-]+|[\s"'“”‘’)\]}>.,;:!?-]+$/g,"");return s.length>=2&&s.length<=80?s:""}
function url(q){return "datalab.html#q="+encodeURIComponent(q)}
function open(q){q=clean(q);if(!q)return;if(HERE){if(window.dlTab)dlTab("search");var h="q="+encodeURIComponent(q);if(location.hash.slice(1)===h){location.hash="";}location.hash=h;scrollTo(0,0);return}window.open(url(q),"_blank","noopener")}
function css(){if(document.getElementById("alab-css"))return;var s=document.createElement("style");s.id="alab-css";
s.textContent='.alab{position:fixed;z-index:2147483000;display:none;font:600 13px/1 system-ui,-apple-system,Segoe UI,sans-serif;color:#08090C;background:#B8FF4D;border:0;border-radius:99px;padding:0 14px;min-height:36px;align-items:center;gap:7px;box-shadow:0 4px 18px rgba(0,0,0,.45);cursor:pointer;max-width:min(88vw,360px);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}.alab.on{display:inline-flex}.alab svg{flex:none}.alab:focus-visible{outline:3px solid #5CE1FF;outline-offset:2px}@media(max-width:700px){.alab{left:50%!important;top:auto!important;bottom:18px;transform:translateX(-50%)}}@media(prefers-reduced-motion:no-preference){.alab.on{animation:alabin .15s ease-out}@keyframes alabin{from{opacity:0}to{opacity:1}}}';
document.head.appendChild(s)}
function make(){if(b)return;css();b=document.createElement("button");b.type="button";b.className="alab";b.setAttribute("aria-label","Explore the selected text in Data Lab");
b.innerHTML='<svg width="16" height="11" viewBox="0 5 32 22" aria-hidden="true"><path d="M2 16C6 9 11 6 16 6s10 3 14 10c-4 7-9 10-14 10S6 23 2 16Z" fill="none" stroke="#08090C" stroke-width="3"/><circle cx="16" cy="16" r="5" fill="#08090C"/></svg><span></span>';
b.addEventListener("mousedown",function(e){e.preventDefault()});b.addEventListener("click",function(){open(cur);hide()});document.body.appendChild(b)}
function hide(){if(b)b.classList.remove("on");if(db)db.classList.remove("on")}
function show(q,rect){make();cur=q;b.querySelector("span").textContent="Explore “"+(q.length>26?q.slice(0,25)+"…":q)+"” in Data Lab";b.classList.add("on");
if(rect){var x=Math.max(8,Math.min(innerWidth-250,rect.left+rect.width/2-110)),y=rect.top-44;if(y<8)y=rect.bottom+10;b.style.left=x+"px";b.style.top=y+"px"}}
function check(){var s=window.getSelection&&getSelection();if(!s||s.isCollapsed||!s.rangeCount){hide();return}
var a=s.anchorNode&&(s.anchorNode.nodeType===1?s.anchorNode:s.anchorNode.parentElement);if(a&&a.closest&&a.closest("input,textarea,.alab,[contenteditable=true]")){hide();return}
var q=clean(s.toString());if(!q){hide();return}var r=s.getRangeAt(0).getBoundingClientRect();show(q,r);dcur=q;if(window.ArgosDefine)dcheck(q,r)}
document.addEventListener("selectionchange",function(){clearTimeout(tm);tm=setTimeout(check,250)});
document.addEventListener("keydown",function(e){if(e.key==="Escape")hide()});
document.addEventListener("scroll",function(){if(b&&b.classList.contains("on")){clearTimeout(tm);tm=setTimeout(check,150)}},true);
/* Alt+click: use the title of the clicked card, row or link */
document.addEventListener("click",function(e){if(!e.altKey||!e.target.closest)return;var el=e.target.closest("[data-lab]");var q=el&&el.getAttribute("data-lab");
if(!q){var c=e.target.closest("a,tr,li,article,.card,.row,.kp,button,[role=button]");if(!c)return;var h=c.querySelector&&c.querySelector("h1,h2,h3,h4,b,strong,a")||c;q=(h.getAttribute&&h.getAttribute("aria-label"))||h.textContent}
q=clean(String(q).split(/\n| · | — | - /)[0]);if(!q)return;e.preventDefault();e.stopPropagation();open(q)},true);

/* ---- Define anything: a sourced definition for the selected text (CISA KEV, MITRE ATT&CK, NVD, the Argos glossary). Reads data/definitions.json once. ---- */
var DEF=null,DEFP=null,dpanel,db,dcur="",dtm;
function slug(x){return String(x||"").toLowerCase().replace(/[^a-z0-9]+/g,"-").replace(/^-|-$/g,"")}
function loadDefs(){if(DEFP)return DEFP;DEFP=fetch("data/definitions.json").then(function(r){return r.ok?r.json():null}).then(function(j){DEF=j&&j.entries?j:null;return DEF}).catch(function(){return null});return DEFP}
function lookupSync(t){if(!DEF)return null;var n=slug(t),A=DEF.alias||{},id=/^cve-\d{4}-\d+$/.test(n)?A[n]:(A["a:"+n]||A["g:"+n]||A[n]);if(!id&&n.length>3&&/s$/.test(n))id=A["a:"+n.slice(0,-1)]||A["g:"+n.slice(0,-1)];return id&&DEF.entries[id]||null}
function lookup(t){return loadDefs().then(function(){return lookupSync(t)})}
function esc(s){return String(s==null?"":s).replace(/[&<>"]/g,function(c){return{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]})}
var TL={cve:"CVE (CISA KEV or NVD)",actor:"Threat actor (MITRE ATT&CK)",malware:"Malware or tool (MITRE ATT&CK)",glossary:"Argos glossary"};
function dcss(){if(document.getElementById("adef-css"))return;var c=document.createElement("style");c.id="adef-css";c.textContent='.alab.alabd{background:#fff}.adef{position:fixed;z-index:2147483001;display:none;max-width:min(92vw,380px);font:14px/1.45 system-ui,-apple-system,Segoe UI,sans-serif;color:#F5F5F7;background:#1C1C1E;border:1px solid #3A3A3C;border-radius:14px;padding:14px 16px 12px;box-shadow:0 8px 30px rgba(0,0,0,.55)}.adef.on{display:block}.adef h4{margin:0 0 2px;font-size:15px}.adef .t{font-size:11px;opacity:.7;margin-bottom:8px}.adef p{margin:0 0 8px}.adef a{color:#5CE1FF}.adef .x{position:absolute;right:8px;top:6px;background:none;border:0;color:inherit;font-size:18px;cursor:pointer;opacity:.7}.adef .r{display:flex;gap:10px;flex-wrap:wrap;font-size:12px}.alab-i{display:inline-block;margin-left:4px;font:700 11px system-ui;cursor:help;opacity:.65;border:1px solid currentColor;border-radius:99px;width:15px;height:15px;line-height:13px;text-align:center}.alab-i:hover{opacity:1}@media(max-width:700px){.adef{left:50%!important;top:auto!important;bottom:70px;transform:translateX(-50%)}}';document.head.appendChild(c)}
function dshow(term,rect){dcss();lookup(term).then(function(e){if(!dpanel){dpanel=document.createElement("div");dpanel.className="adef";dpanel.setAttribute("role","dialog");dpanel.setAttribute("aria-label","Definition");document.body.appendChild(dpanel);dpanel.addEventListener("mousedown",function(ev){ev.stopPropagation()})}
 var q=String(term||"").trim();var h;if(e){var src=/^https?:\/\//.test(e.source_url||"")?e.source_url:"";h='<button class="x" type="button" aria-label="Close">&times;</button><h4>'+esc(e.label)+'</h4><div class="t">'+esc(TL[e.type]||e.type)+'</div><p>'+esc(e.definition)+'</p><div class="r"><span>Source: '+(src?'<a href="'+esc(src)+'" target="_blank" rel="noopener">'+esc(e.source_name||"source")+'</a>':esc(e.source_name||"source"))+'</span>'+(e.updated?'<span>updated '+esc(String(e.updated).slice(0,10))+'</span>':'')+'<a href="#" data-dq="'+esc(q)+'">Explore in Data Lab</a></div>'}
 else h='<button class="x" type="button" aria-label="Close">&times;</button><h4>'+esc(q)+'</h4><p>No sourced definition yet. Definitions come from CISA KEV, MITRE ATT&amp;CK, NVD and the Argos glossary; NVD entries fill in over time.</p><div class="r"><a href="#" data-dq="'+esc(q)+'">Explore in Data Lab</a></div>';
 dpanel.innerHTML=h;dpanel.classList.add("on");var r=rect||{left:innerWidth/2-100,bottom:innerHeight/3,top:innerHeight/3,width:0};dpanel.style.left=Math.max(8,Math.min(innerWidth-390,r.left))+"px";dpanel.style.top=Math.min(innerHeight-200,(r.bottom||r.top)+10)+"px";
 dpanel.querySelector(".x").onclick=function(){dpanel.classList.remove("on")};var a=dpanel.querySelector("[data-dq]");if(a)a.onclick=function(ev){ev.preventDefault();open(a.getAttribute("data-dq"));dpanel.classList.remove("on")}})}
function dmake(){if(db)return;dcss();db=document.createElement("button");db.type="button";db.className="alab alabd";db.textContent="Define";db.setAttribute("aria-label","Show a sourced definition of the selected text");db.addEventListener("mousedown",function(e){e.preventDefault()});db.addEventListener("click",function(){var r=db._r;dshow(dcur,r);hide()});document.body.appendChild(db)}
function dcheck(q,rect){lookup(q).then(function(e){if(!e||q!==dcur){if(db)db.classList.remove("on");return}dmake();db._r=rect;db.classList.add("on");if(b){var br=b.getBoundingClientRect();db.style.left=Math.min(innerWidth-90,br.right+8)+"px";db.style.top=br.top+"px";if(innerWidth<=700){db.style.left="50%";db.style.top="auto";db.style.bottom="62px"}}})}
document.addEventListener("keydown",function(e){if(e.key==="Escape"&&dpanel)dpanel.classList.remove("on")});document.addEventListener("mousedown",function(e){if(dpanel&&dpanel.classList.contains("on")&&!(e.target.closest&&e.target.closest(".adef,.alab-i")))dpanel.classList.remove("on")});
/* a small "i" after known terms (table headings, summaries, definition lists) opens the definition */
function scan(root){if(!DEF)return;var G=DEF.alias||{};[].forEach.call((root||document).querySelectorAll("th,dt,summary,.kdef"),function(el){if(el.getAttribute("data-defd"))return;el.setAttribute("data-defd","1");var t=(el.firstChild&&el.firstChild.nodeType===3?el.firstChild.textContent:el.textContent).replace(/\s+/g," ").trim();if(!t||t.length>40)return;var id=G["g:"+slug(t)];if(!id)return;var i=document.createElement("span");i.className="alab-i";i.setAttribute("role","button");i.setAttribute("tabindex","0");i.setAttribute("aria-label","Define "+t);i.title="Define "+t;i.textContent="i";i.addEventListener("click",function(ev){ev.preventDefault();ev.stopPropagation();dshow(t,i.getBoundingClientRect())});i.addEventListener("keydown",function(ev){if(ev.key==="Enter"||ev.key===" "){ev.preventDefault();ev.stopPropagation();dshow(t,i.getBoundingClientRect())}});el.appendChild(i)})}
var stm;function rescan(){clearTimeout(stm);stm=setTimeout(function(){dcss();scan(document)},500)}
window.ArgosDefine={lookup:lookup,lookupSync:lookupSync,show:dshow,load:loadDefs,scan:scan};
function boot(){loadDefs().then(function(){dcss();scan(document);try{new MutationObserver(rescan).observe(document.body,{childList:true,subtree:true})}catch(e){}})}
if(document.readyState==="loading")document.addEventListener("DOMContentLoaded",boot);else boot();
})();
