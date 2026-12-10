/* Argos Sentinel: shared motion effects (original code, no libraries, no network).
   Scroll reveals, count-up numbers, growing bars, cursor spotlight + glow edge on cards,
   a logo eye whose pupil follows the pointer, button ripple, and a glitch on page titles.
   Everything is skipped for visitors who prefer reduced motion. */
(function(){
  if(window.__argosFx)return;window.__argosFx=1;
  var RM=false;try{RM=matchMedia("(prefers-reduced-motion: reduce)").matches}catch(_){}
  var css=
  ".fx-in{opacity:0;transform:translateY(22px) scale(.985);filter:blur(6px);transition:opacity .8s cubic-bezier(.2,.7,.2,1),transform .8s cubic-bezier(.2,.7,.2,1),filter .8s ease;transition-delay:var(--fxd,0ms)}"+
  ".fx-in.fx-on{opacity:1;transform:none;filter:none}"+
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
  "@keyframes blink{0%,100%{opacity:1}50%{opacity:0}}.blinking{animation:blink 1.5s infinite;animation-timing-function:ease-in-out}.an-bd.an-hi{animation:blink 1.5s ease-in-out infinite}";
  if(RM){css=".card::after,.kp::after{display:none}"}
  var st=document.createElement("style");st.id="argos-fx";st.textContent=css;document.head.appendChild(st);
  if(RM)return;

  var start=(window.__argosBlinkMs||0)+150;
  function ready(f){if(document.readyState!=="loading")f();else document.addEventListener("DOMContentLoaded",f)}
  function prep(){
    var items=[].slice.call(document.querySelectorAll("main .card, main .now, main .kp, main .top, main > .g > *, main .k, main table, main h2"));
    var seen=new Set(),n=0;
    items=items.filter(function(e){if(seen.has(e)||e.closest(".fx-in"))return false;seen.add(e);return true});
    items.forEach(function(e){e.classList.add("fx-in");e.style.setProperty("--fxd",Math.min(n++,12)*70+"ms")});
    function show(e){e.classList.add("fx-on");[].forEach.call(e.querySelectorAll(".bar"),function(b,i){b.classList.add("fx-bar");b.style.setProperty("--fxd",i*60+"ms");requestAnimationFrame(function(){requestAnimationFrame(function(){b.classList.add("fx-on")})})});count(e)}
    var io=new IntersectionObserver(function(es){es.forEach(function(x){if(x.isIntersecting){io.unobserve(x.target);setTimeout(function(){show(x.target)},Math.max(0,start-performance.now()))}})},{threshold:.06});
    items.forEach(function(e){io.observe(e)});
    setTimeout(function(){items.forEach(function(e){if(!e.classList.contains("fx-on"))show(e)})},start+4500);
  }
  function count(root){
    [].forEach.call(root.querySelectorAll(".kp .n, .n"),function(el){
      if(el.__c||!/^\d[\d,]*$/.test(el.textContent.trim()))return;el.__c=1;
      var to=parseInt(el.textContent.replace(/,/g,""),10),t0=performance.now(),d=1400;if(to<2)return;
      (function tick(t){var p=Math.min(1,(t-t0)/d),e=1-Math.pow(1-p,4);el.textContent=Math.round(to*e).toLocaleString("en-US").replace(/,/g,to>9999?",":"");if(p<1)requestAnimationFrame(tick);else el.textContent=String(to)})(t0)})
  }
  document.addEventListener("pointermove",function(e){
    var c=e.target.closest&&e.target.closest(".card,.kp");
    if(c){var r=c.getBoundingClientRect();c.style.setProperty("--mx",(e.clientX-r.left)+"px");c.style.setProperty("--my",(e.clientY-r.top)+"px")}
    var p=document.querySelector(".brand .eyeo circle:last-of-type");
    if(p){var b=p.ownerSVGElement.getBoundingClientRect(),cx=b.left+b.width/2,cy=b.top+b.height/2,dx=e.clientX-cx,dy=e.clientY-cy,m=Math.hypot(dx,dy)||1,k=Math.min(3.2,m/60);
      p.style.transition="transform .12s ease-out";p.style.transform="translate("+(dx/m*k).toFixed(2)+"px,"+(dy/m*k*.7).toFixed(2)+"px)"}
  },{passive:true});
  document.addEventListener("pointerdown",function(e){
    var b=e.target.closest&&e.target.closest("button");if(!b)return;var r=b.getBoundingClientRect(),s=Math.max(r.width,r.height)*2,x=document.createElement("span");
    x.className="fx-rip";x.style.cssText="width:"+s+"px;height:"+s+"px;left:"+(e.clientX-r.left-s/2)+"px;top:"+(e.clientY-r.top-s/2)+"px";b.appendChild(x);setTimeout(function(){x.remove()},650)});
  ready(function(){
    prep();var h=document.querySelector("main h1");if(h)h.classList.add("fx-glitch");
  });
})();
