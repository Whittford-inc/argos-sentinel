/* Argos Sentinel: shared motion effects (original code, no libraries, no network).
   Scroll reveals, count-up numbers, growing bars, cursor spotlight + glow edge on cards,
   a logo eye whose pupil follows the pointer, button ripple, and a glitch on page titles.
   Everything is skipped for visitors who prefer reduced motion. */
(function(){
  if(window.__argosFx)return;window.__argosFx=1;
  var RM=false;try{RM=matchMedia("(prefers-reduced-motion: reduce)").matches}catch(_){}
  var css=
  "@keyframes fxSoft{from{opacity:0}to{opacity:1}}#root{animation:fxSoft 1.6s cubic-bezier(.2,.7,.2,1) var(--fxh,1.7s) both}"+
  "@keyframes fxHead{from{opacity:0;transform:translateY(-100%)}to{opacity:1;transform:none}}header{animation:fxHead .8s cubic-bezier(.2,.8,.2,1) var(--fxh,1.7s) both}"+
  ".fx-in{opacity:0}"+
  ".fx-in.fx-on{opacity:1;animation:fxOn .85s cubic-bezier(.2,.7,.2,1) var(--fxd,0ms) both}"+
  "@keyframes fxOn{0%{opacity:0;clip-path:inset(0 0 100% 0);filter:brightness(2.6) saturate(1.4)}38%{opacity:1;clip-path:inset(0 0 0 0);filter:brightness(1.9)}52%{opacity:.5}66%{opacity:1;filter:brightness(1.35)}100%{opacity:1;clip-path:none;filter:none}}"+
  "#fx-scan{position:fixed;left:0;right:0;top:0;height:2px;z-index:2147483000;pointer-events:none;background:linear-gradient(90deg,transparent,#64d2ff 20%,#fff 50%,#64d2ff 80%,transparent);box-shadow:0 0 22px 6px rgba(10,132,255,.55),0 0 60px 18px rgba(10,132,255,.25);opacity:0;animation:fxScan 1.25s cubic-bezier(.45,.05,.35,1) var(--fxh,1.7s) both}"+
  "#fx-veil{position:fixed;inset:0;z-index:2147482990;pointer-events:none;-webkit-backdrop-filter:blur(16px) saturate(.8);backdrop-filter:blur(16px) saturate(.8);background:rgba(8,12,20,.18);clip-path:inset(0 0 0 0);animation:fxVeil 1.25s cubic-bezier(.45,.05,.35,1) var(--fxh,1.7s) both}"+
  "@keyframes fxVeil{from{clip-path:inset(0 0 0 0)}to{clip-path:inset(100% 0 0 0)}}"+
  "@keyframes fxScan{0%{opacity:1;transform:translateY(0)}92%{opacity:1}100%{opacity:0;transform:translateY(100vh)}}"+
  ".anav .an-t,.anav .an-qs{animation:fxNav .6s cubic-bezier(.2,.8,.2,1) calc(var(--fxh,1.7s) + var(--ni,0)*55ms) both}@keyframes fxNav{from{opacity:0;transform:translateY(-8px)}to{opacity:1;transform:none}}"+
  ".fx-bar{transform-origin:0 50%;transform:scaleX(0);transition:transform 1.1s cubic-bezier(.2,.8,.2,1);transition-delay:var(--fxd,0ms)}.fx-bar.fx-on{transform:scaleX(1)}"+
  ".card,.kp,.now,.v{position:relative;transition:transform .35s cubic-bezier(.2,.7,.2,1),box-shadow .35s ease}"+
  ".card:hover,.kp:hover{transform:translateY(-3px);box-shadow:0 14px 40px -14px rgba(10,132,255,.45)}"+
  ".card::after,.kp::after{content:'';position:absolute;inset:0;border-radius:inherit;pointer-events:none;opacity:0;transition:opacity .35s ease;"+
   "background:radial-gradient(260px circle at var(--mx,50%) var(--my,50%),rgba(10,132,255,.16),transparent 65%)}"+
  ".card:hover::after,.kp:hover::after{opacity:1}"+
  ".fx-glitch{position:relative;display:inline-block}.fx-glitch:hover{animation:fxg .45s steps(2,end) 1}"+
  "@keyframes fxg{0%{text-shadow:2px 0 #ff453a,-2px 0 #0A84FF;transform:translateX(0)}25%{text-shadow:-3px 0 #ff453a,3px 0 #64d2ff;transform:translateX(-2px) skewX(-4deg)}"+
   "50%{text-shadow:3px 1px #ff453a,-3px -1px #0A84FF;transform:translateX(2px)}75%{text-shadow:-2px 0 #64d2ff,2px 0 #ff453a;transform:translateX(-1px) skewX(3deg)}100%{text-shadow:none;transform:none}}"+
  "button,.act button{position:relative;overflow:hidden}.fx-rip{position:absolute;border-radius:50%;pointer-events:none;background:rgba(255,255,255,.35);transform:scale(0);animation:fxr .6s ease-out forwards}"+
  "@keyframes fxr{to{transform:scale(1);opacity:0}}"+
  ".anav .t,.anav a{transition:color .2s ease,text-shadow .3s ease}.anav .t:hover{text-shadow:0 0 14px rgba(10,132,255,.7)}"+
  ".kp .n.up{animation:fxp 2.4s ease-in-out infinite}@keyframes fxp{50%{text-shadow:0 0 18px currentColor}}"+
  "@keyframes blink{0%,100%{opacity:1}50%{opacity:0}}.blinking{animation:blink 1.5s infinite;animation-timing-function:ease-in-out}";
  if(RM){css=".card::after,.kp::after{display:none}"}
  var glass="@media (prefers-color-scheme:dark){"+
   "html{background:#05070b}body{background:radial-gradient(1200px 700px at 78% -10%,rgba(10,132,255,.10),transparent 60%),radial-gradient(900px 600px at 5% 105%,rgba(191,90,242,.07),transparent 60%),#05070b!important}"+
   "body::before{content:'';position:fixed;inset:0;z-index:-1;pointer-events:none;opacity:.55;background-image:radial-gradient(1px 1px at 12% 18%,#fff,transparent),radial-gradient(1px 1px at 34% 72%,#cfe3ff,transparent),radial-gradient(1.2px 1.2px at 58% 30%,#fff,transparent),radial-gradient(1px 1px at 81% 64%,#cfe3ff,transparent),radial-gradient(1px 1px at 92% 12%,#fff,transparent),radial-gradient(1px 1px at 23% 91%,#fff,transparent),radial-gradient(1.2px 1.2px at 68% 88%,#cfe3ff,transparent),radial-gradient(1px 1px at 46% 8%,#fff,transparent);background-size:520px 460px}"+
   ".card,.kp,.now,#chg,details,#sb{background:rgba(18,22,32,.56)!important;-webkit-backdrop-filter:blur(22px) saturate(1.4);backdrop-filter:blur(22px) saturate(1.4);border:.5px solid rgba(255,255,255,.10)!important;border-radius:18px!important;box-shadow:0 10px 30px -18px rgba(0,0,0,.8)!important}"+
   "h2{letter-spacing:.12em;text-transform:uppercase;font-size:11px!important;font-weight:600;color:rgba(235,240,255,.58)}"+
   "header{background:rgba(5,7,11,.62)!important;-webkit-backdrop-filter:blur(22px) saturate(1.4);backdrop-filter:blur(22px) saturate(1.4);border-bottom:.5px solid rgba(255,255,255,.10)!important}}";
  document.head.appendChild(Object.assign(document.createElement("style"),{id:"argos-glass",textContent:glass}));
  var st=document.createElement("style");st.id="argos-fx";st.textContent=css;document.head.appendChild(st);
  if(RM)return;

  /* ---- more motion: load bar, arrow nudge, success check + confetti, twinkling sky, page exit ---- */
  (function(){
    var c=document.createElement("style");c.id="argos-fx2";c.textContent=
     "#fx-prog{position:fixed;left:0;top:0;height:2px;width:0;z-index:2147483001;pointer-events:none;background:linear-gradient(90deg,#0A84FF,#64d2ff,#fff);box-shadow:0 0 12px rgba(10,132,255,.9);transition:width .5s ease,opacity .5s ease .25s}"+
     "@media (prefers-color-scheme:dark){body::before{animation:fxTw 7s ease-in-out infinite alternate}}@keyframes fxTw{from{opacity:.3}to{opacity:.7}}"+
     ".fx-arr{display:inline-block;transition:transform .25s cubic-bezier(.2,.8,.2,1)}a:hover>.fx-arr,button:hover>.fx-arr{transform:translateX(5px)}"+
     ".fx-ck{display:inline-block;width:1.05em;height:1.05em;vertical-align:-.15em;margin-right:.35em}.fx-ck path{fill:none;stroke:#30d158;stroke-width:3.2;stroke-linecap:round;stroke-linejoin:round;stroke-dasharray:26;stroke-dashoffset:26;animation:fxDraw .55s ease-out .05s forwards}@keyframes fxDraw{to{stroke-dashoffset:0}}"+
     ".fx-conf{position:fixed;inset:0;z-index:2147483002;pointer-events:none}"+
     "#fx-leave{position:fixed;inset:0;z-index:2147483600;background:#05070b;opacity:0;pointer-events:none;transition:opacity .22s ease}#fx-leave.on{opacity:1;pointer-events:auto}"+
     ".tag.rw{animation:fxGlow 2.6s ease-in-out infinite}@keyframes fxGlow{50%{box-shadow:0 0 12px rgba(255,69,58,.65)}}"+
     ".anav .an-t:active,button:active{transform:scale(.96)}button,.anav .an-t{transition:transform .15s ease,background .2s,color .2s}";
    document.head.appendChild(c);
    /* top load bar */
    var pb=document.createElement("div");pb.id="fx-prog";document.documentElement.appendChild(pb);
    requestAnimationFrame(function(){pb.style.width="72%"});
    function done(){pb.style.width="100%";pb.style.opacity="0";setTimeout(function(){pb.remove()},900)}
    if(document.readyState==="complete")setTimeout(done,350);else addEventListener("load",function(){setTimeout(done,250)});
    /* page exit: the page fades to black before the next one blinks open */
    var lv=document.createElement("div");lv.id="fx-leave";
    ready(function(){document.body.appendChild(lv)});
    document.addEventListener("click",function(e){
      if(e.defaultPrevented||e.button||e.metaKey||e.ctrlKey||e.shiftKey||e.altKey)return;
      var a=e.target.closest&&e.target.closest("a[href]");if(!a||a.target==="_blank"||a.hasAttribute("download"))return;
      var u;try{u=new URL(a.href,location.href)}catch(_){return}
      if(u.origin!==location.origin||(u.pathname===location.pathname&&u.search===location.search)||!/\.html?$|\/$/.test(u.pathname))return;
      e.preventDefault();lv.classList.add("on");setTimeout(function(){location.href=u.href},210)});
    addEventListener("pageshow",function(){lv.classList.remove("on")});
    /* arrows nudge on hover */
    ready(function(){setTimeout(function(){[].forEach.call(document.querySelectorAll("main a, main button"),function(el){
      var n=el.lastChild;if(n&&n.nodeType===3&&/[→]\s*$/.test(n.nodeValue)){var m=n.nodeValue.match(/^([\s\S]*?)(\s*[→]\s*)$/);if(m){n.nodeValue=m[1];var s=document.createElement("span");s.className="fx-arr";s.textContent=" →";el.appendChild(s)}}})},900)});
    /* confirmation check + confetti when a button says Copied / Saved */
    function confetti(x,y){var cv=document.createElement("canvas");cv.className="fx-conf";cv.width=innerWidth;cv.height=innerHeight;document.body.appendChild(cv);var g=cv.getContext("2d"),P=[],cols=["#0A84FF","#64d2ff","#30d158","#ffd60a","#bf5af2","#ff453a"];
      for(var i=0;i<34;i++){var a=Math.random()*6.283,s=2+Math.random()*5;P.push({x:x,y:y,vx:Math.cos(a)*s,vy:Math.sin(a)*s-3,r:2+Math.random()*3,c:cols[i%6],rot:Math.random()*6,vr:(Math.random()-.5)*.4})}
      var t0=performance.now();(function f(n){var p=(n-t0)/1100;g.clearRect(0,0,cv.width,cv.height);if(p>=1){cv.remove();return}P.forEach(function(q){q.vy+=.16;q.x+=q.vx;q.y+=q.vy;q.rot+=q.vr;g.save();g.globalAlpha=1-p;g.translate(q.x,q.y);g.rotate(q.rot);g.fillStyle=q.c;g.fillRect(-q.r,-q.r/2,q.r*2,q.r);g.restore()});requestAnimationFrame(f)})(t0)}
    var mo=new MutationObserver(function(ms){ms.forEach(function(m){var b=m.target&&(m.target.nodeType===3?m.target.parentElement:m.target);b=b&&b.closest&&b.closest("button");
      if(!b||b.__ck)return;var tx=(b.textContent||"").trim();if(/^(Copied|Saved)/.test(tx)){b.__ck=1;var s=document.createElementNS("http://www.w3.org/2000/svg","svg");s.setAttribute("viewBox","0 0 24 24");s.setAttribute("class","fx-ck");s.innerHTML='<path d="M4 12.5l5 5L20 6.5"/>';b.insertBefore(s,b.firstChild);var r=b.getBoundingClientRect();confetti(r.left+r.width/2,r.top+r.height/2);setTimeout(function(){b.__ck=0;if(s.parentNode)s.remove()},1900)}})});
    ready(function(){mo.observe(document.body,{subtree:true,childList:true,characterData:true})});
  })();

  var start=(window.__argosBlinkMs||0)+150;document.documentElement.style.setProperty("--fxh",((window.__argosBlinkMs||0)/1000)+"s");
  function ready(f){if(document.readyState!=="loading")f();else document.addEventListener("DOMContentLoaded",f)}
  function prep(){
    var items=[].slice.call(document.querySelectorAll("main .card, main .now, main .kp, main .top, main > .g > *, main .k, main table, main h2"));
    var seen=new Set(),n=0;
    items=items.filter(function(e){if(seen.has(e)||e.closest(".fx-in"))return false;seen.add(e);return true});
    items.forEach(function(e){e.classList.add("fx-in");var top=e.getBoundingClientRect().top;e.style.setProperty("--fxd",top<innerHeight?Math.round(Math.max(0,top)/innerHeight*1050+(n++%3)*40)+"ms":"0ms")});
    function show(e){e.classList.add("fx-on");try{descramble(e,0)}catch(_){}[].forEach.call(e.querySelectorAll(".bar"),function(b,i){b.classList.add("fx-bar");b.style.setProperty("--fxd",i*60+"ms");requestAnimationFrame(function(){requestAnimationFrame(function(){b.classList.add("fx-on")})})});count(e)}
    var io=new IntersectionObserver(function(es){es.forEach(function(x){if(x.isIntersecting){io.unobserve(x.target);setTimeout(function(){show(x.target)},Math.max(0,start-performance.now()))}})},{threshold:.06});
    items.forEach(function(e){io.observe(e)});
    setTimeout(function(){items.forEach(function(e){if(!e.classList.contains("fx-on"))show(e)})},start+4500);
  }
  /* The blue scan line descrambles the page: text under each element starts as noise and resolves as the line reaches it. */
  var G="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789#%&*+=",jobs=[],loop=false;
  function scr(s,p){var o="";for(var i=0;i<s.length;i++){var c=s[i];o+=(/[A-Za-z0-9]/.test(c)&&i/s.length>=p)?G[Math.floor(Math.random()*G.length)]:c}return o}
  function descramble(root,base){
    var w=document.createTreeWalker(root,NodeFilter.SHOW_TEXT,{acceptNode:function(n){var p=n.parentNode;if(!p||/^(SCRIPT|STYLE|TEXTAREA|OPTION)$/.test(p.nodeName)||p.closest&&p.closest(".n,.bar,[contenteditable],input"))return NodeFilter.FILTER_REJECT;return/[A-Za-z0-9]/.test(n.nodeValue)?NodeFilter.FILTER_ACCEPT:NodeFilter.FILTER_REJECT}}),a=[],n,cnt=0;
    while((n=w.nextNode())&&a.length<220){cnt+=n.nodeValue.length;if(cnt>6000)break;a.push(n)}
    var now=performance.now();
    a=a.filter(function(nd){return !nd.__j&&!nd.__d});
    a.forEach(function(nd){nd.__j=1;var r=(nd.parentNode.getBoundingClientRect?nd.parentNode.getBoundingClientRect():{top:0}),d=r.top<innerHeight?Math.round(Math.max(0,r.top)/innerHeight*1050):0,o=nd.nodeValue;
      nd.nodeValue=scr(o,0);jobs.push({n:nd,o:o,t0:now+base+d,dur:650+Math.min(500,o.length*6)})});
    if(!loop){loop=true;requestAnimationFrame(step)}
  }
  function step(now){
    jobs=jobs.filter(function(j){if(now<j.t0){return true}var p=(now-j.t0)/j.dur;if(p>=1){j.n.nodeValue=j.o;j.n.__d=1;j.n.__j=0;return false}
      var s=j.o,out="",cut=p;for(var i=0;i<s.length;i++){var c=s[i];out+=(/[A-Za-z0-9]/.test(c)&&i/s.length>=cut)?G[Math.floor(Math.random()*G.length)]:c}j.n.nodeValue=out;return true});
    if(jobs.length)requestAnimationFrame(step);else loop=false}
  function count(root){
    [].forEach.call(root.querySelectorAll(".kp .n, .n"),function(el){
      if(el.__c||!/^\d[\d,]*$/.test(el.textContent.trim()))return;el.__c=1;
      var to=parseInt(el.textContent.replace(/,/g,""),10),t0=performance.now(),d=1400;if(to<2)return;
      (function tick(t){var p=Math.min(1,(t-t0)/d),e=1-Math.pow(1-p,4);el.textContent=Math.round(to*e).toLocaleString("en-US").replace(/,/g,to>9999?",":"");if(p<1)requestAnimationFrame(tick);else el.textContent=String(to)})(t0)})
  }
  var lastMove=0,tgx=0,tgy=0,cgx=0,cgy=0,idleT=0;
  function pup(){return document.querySelector("header .eyeo circle:last-of-type, header[data-brand] h1 svg circle:last-of-type")}
  (function eyeLoop(now){var p=pup();if(p){if(now-lastMove>1800&&now>idleT){tgx=(Math.random()*2-1);tgy=(Math.random()*2-1)*.8;idleT=now+900+Math.random()*1700}   /* glance around when the pointer is still */
    cgx+=(tgx-cgx)*.14;cgy+=(tgy-cgy)*.14;p.style.transform="translate("+(cgx*3.4).toFixed(2)+"px,"+(cgy*1.7).toFixed(2)+"px)"}requestAnimationFrame(eyeLoop)})(0);
  document.addEventListener("pointermove",function(e){
    var c=e.target.closest&&e.target.closest(".card,.kp");
    if(c){var r=c.getBoundingClientRect();c.style.setProperty("--mx",(e.clientX-r.left)+"px");c.style.setProperty("--my",(e.clientY-r.top)+"px")}
    lastMove=performance.now();var p=pup();if(p){var b=p.ownerSVGElement.getBoundingClientRect(),cx=b.left+b.width/2,cy=b.top+b.height/2,dx=e.clientX-cx,dy=e.clientY-cy,m=Math.hypot(dx,dy)||1,k=Math.min(1,m/160);tgx=dx/m*k;tgy=dy/m*k}
  },{passive:true});
  document.addEventListener("pointerdown",function(e){
    var b=e.target.closest&&e.target.closest("button");if(!b)return;var r=b.getBoundingClientRect(),s=Math.max(r.width,r.height)*2,x=document.createElement("span");
    x.className="fx-rip";x.style.cssText="width:"+s+"px;height:"+s+"px;left:"+(e.clientX-r.left-s/2)+"px;top:"+(e.clientY-r.top-s/2)+"px";b.appendChild(x);setTimeout(function(){x.remove()},650)});
  ready(function(){
    if(!/\/pulse\.html$/i.test(location.pathname)&&!document.getElementById("fx-veil")){var vl=document.createElement("div");vl.id="fx-veil";document.body.appendChild(vl);setTimeout(function(){vl.remove()},start+1500)}
    if(!document.getElementById("fx-scan")){var sc=document.createElement("div");sc.id="fx-scan";document.body.appendChild(sc);setTimeout(function(){sc.remove()},start+1500)}
    [].forEach.call(document.querySelectorAll(".anav .an-t,.anav .an-qs"),function(a,i){a.style.setProperty("--ni",i)});
    prep();var h=document.querySelector("main h1");if(h)h.classList.add("fx-glitch");
  });
})();
(function(){var q=document.createElement("script");q.src="argos_dodge.js";document.head.appendChild(q)})();
