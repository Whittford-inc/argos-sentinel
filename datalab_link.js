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
function hide(){if(b)b.classList.remove("on")}
function show(q,rect){make();cur=q;b.querySelector("span").textContent="Explore “"+(q.length>26?q.slice(0,25)+"…":q)+"” in Data Lab";b.classList.add("on");
if(rect){var x=Math.max(8,Math.min(innerWidth-250,rect.left+rect.width/2-110)),y=rect.top-44;if(y<8)y=rect.bottom+10;b.style.left=x+"px";b.style.top=y+"px"}}
function check(){var s=window.getSelection&&getSelection();if(!s||s.isCollapsed||!s.rangeCount){hide();return}
var a=s.anchorNode&&(s.anchorNode.nodeType===1?s.anchorNode:s.anchorNode.parentElement);if(a&&a.closest&&a.closest("input,textarea,.alab,[contenteditable=true]")){hide();return}
var q=clean(s.toString());if(!q){hide();return}var r=s.getRangeAt(0).getBoundingClientRect();show(q,r)}
document.addEventListener("selectionchange",function(){clearTimeout(tm);tm=setTimeout(check,250)});
document.addEventListener("keydown",function(e){if(e.key==="Escape")hide()});
document.addEventListener("scroll",function(){if(b&&b.classList.contains("on")){clearTimeout(tm);tm=setTimeout(check,150)}},true);
/* Alt+click: use the title of the clicked card, row or link */
document.addEventListener("click",function(e){if(!e.altKey||!e.target.closest)return;var el=e.target.closest("[data-lab]");var q=el&&el.getAttribute("data-lab");
if(!q){var c=e.target.closest("a,tr,li,article,.card,.row,.kp,button,[role=button]");if(!c)return;var h=c.querySelector&&c.querySelector("h1,h2,h3,h4,b,strong,a")||c;q=(h.getAttribute&&h.getAttribute("aria-label"))||h.textContent}
q=clean(String(q).split(/\n| · | — | - /)[0]);if(!q)return;e.preventDefault();e.stopPropagation();open(q)},true);
})();
