/* Argos Sentinel: every page "blinks" open on load, like an eye. No libraries, no network.
   Drawn on a canvas and driven by the clock (not by frame count), so it stays smooth even if frames drop.
   Skipped for visitors who prefer reduced motion. window.__argosBlinkMs = when the blink ends. */
(function(){
  if(window.__argosBlink)return;window.__argosBlink=1;window.__argosBlinkMs=0;
  try{if(matchMedia("(prefers-reduced-motion: reduce)").matches)return}catch(_){}
  /* The blink-open is only for the front doors (Pulse home and the Map). Every other page, like Alerts, loads straight into the reveal. */
  if(!/(^\/$|\/(index|pulse)\.html$)/i.test(location.pathname))return;
  /* Once per browser session: repeat visits open straight onto the page. */
  try{if(sessionStorage.getItem("argos_blinked"))return;sessionStorage.setItem("argos_blinked","1")}catch(_){}
  var D=1200;window.__argosBlinkMs=D;
  var c=document.createElement("canvas");c.id="argos-blink";c.setAttribute("aria-hidden","true");
  c.style.cssText="position:fixed;left:0;top:0;width:100vw;height:100vh;z-index:2147483647;pointer-events:none";
  (document.body||document.documentElement).appendChild(c);
  var x=c.getContext("2d"),W=0,H=0,dpr=Math.min(2,window.devicePixelRatio||1);
  function size(){W=innerWidth;H=innerHeight;c.width=Math.round(W*dpr);c.height=Math.round(H*dpr);x.setTransform(dpr,0,0,dpr,0,0)}
  size();
  var ss=function(a,b,t){t=Math.max(0,Math.min(1,(t-a)/(b-a)));return t*t*t*(t*(t*6-15)+10)};   /* smootherstep: no visible start/stop */
  var t0=null;
  function shape(t){
    /* returns [openness 0..1, spread 0..1]: first a half-open flutter, a full close, then one long smooth opening */
    var half=ss(0,.22,t)*(1-ss(.22,.38,t))*.5;
    var full=ss(.40,1,t);
    return [Math.max(half,full),Math.max(.45*ss(0,.22,t)*(1-ss(.22,.38,t)),.45+.55*full)];
  }
  function draw(now){
    if(t0==null)t0=now;var t=Math.min(1,(now-t0)/D);
    x.clearRect(0,0,W,H);
    var s=shape(t),o=s[0],sp=s[1],rx=W*(.14+.9*Math.pow(sp,1.6)),ry=H*(.004+.9*Math.pow(o,1.5));
    x.save();x.fillStyle="#000";x.beginPath();x.rect(0,0,W,H);x.ellipse(W/2,H/2,rx,ry,0,0,6.2832,true);x.fill("evenodd");
    var a=(1-ss(.78,1,t))*.9;
    if(a>.01){x.strokeStyle="rgba(10,132,255,"+a.toFixed(3)+")";x.lineWidth=2;x.shadowColor="rgba(10,132,255,.9)";x.shadowBlur=14;x.beginPath();x.ellipse(W/2,H/2,rx,Math.max(ry,.5),0,0,6.2832);x.stroke()}
    x.restore();
    if(t<1)requestAnimationFrame(draw);else if(c.parentNode)c.parentNode.removeChild(c);
  }
  addEventListener("resize",size);
  requestAnimationFrame(draw);
  setTimeout(function(){if(c.parentNode)c.parentNode.removeChild(c)},D+800);
})();
