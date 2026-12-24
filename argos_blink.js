/* Argos Sentinel: "first light", the opening on Pulse and the home page. From black, a spark climbs the edge of the
   Earth and the atmosphere lights up behind it; the curve sits exactly where Pulse draws its globe, so it dissolves into the page.
   No libraries, no network. Clock-driven, so dropped frames never slow it. Skipped for reduced motion; any click, key or scroll
   ends it early. Shown once per browser session; add ?intro=1 to replay it.
   (The file and window.__argosBlinkMs keep their old names because the compiled map page and argos_fx.js use them.
   __argosBlinkMs = when the page underneath should start its own reveal.) */
(function(){
  if(window.__argosBlink)return;window.__argosBlink=1;window.__argosBlinkMs=0;
  try{if(matchMedia("(prefers-reduced-motion: reduce)").matches)return}catch(_){}
  if(!/(^\/$|\/(index|pulse)\.html$|\/$)/i.test(location.pathname))return;
  var again=/[?&]intro=1/.test(location.search);
  try{if(!again&&sessionStorage.getItem("argos_intro"))return;sessionStorage.setItem("argos_intro","1")}catch(_){}
  var RISE=1250,HOLD=1150,FADE=900;window.__argosBlinkMs=HOLD;
  var c=document.createElement("canvas");c.id="argos-blink";c.setAttribute("aria-hidden","true");
  c.style.cssText="position:fixed;left:0;top:0;width:100vw;height:100vh;z-index:2147483647;pointer-events:none;background:#000";
  (document.body||document.documentElement).appendChild(c);
  var x=c.getContext("2d"),W,H,dpr=Math.min(2,window.devicePixelRatio||1),CX,CY,R;
  function size(){W=innerWidth;H=innerHeight;c.width=Math.round(W*dpr);c.height=Math.round(H*dpr);
    /* same geometry as resize() in pulse.html */
    if(W<=760){R=W*.80;CX=W*.84;CY=H*.245}else{R=Math.max(W*.44,H*.60);CX=W*.365+R;CY=H*.42}}
  size();
  function cl(v){return v<0?0:v>1?1:v}
  function io(v){v=cl(v);return v*v*v*(v*(v*6-15)+10)}
  function out(v){return 1-Math.pow(1-cl(v),3)}
  function rad(X,Y,r0,r1,st){var g=x.createRadialGradient(X,Y,r0,X,Y,r1);st.forEach(function(s){g.addColorStop(s[0],s[1])});return g}
  var t0=null,cut=0,done=0;
  function end(){done=1;removeEventListener("resize",size);if(c.parentNode)c.parentNode.removeChild(c)}
  function draw(now){
    if(done)return;if(t0==null)t0=now;var t=now-t0,p=io(t/RISE);
    /* the camera eases in and locks onto the page's own curve before the fade */
    var r=R*(1+.07*(1-out(t/(HOLD+250)))),cx=CX+(r-R)*.9,cy=CY;
    /* spark: from below the screen up the left edge and over the top */
    var a0=Math.asin(Math.min(.97,(H*1.04-cy)/r)),a1=-Math.asin(Math.min(.97,(cy+H*.06)/r)),a=a0+(a1-a0)*p,
        sx=cx-Math.cos(a)*r*1.004,sy=cy+Math.sin(a)*r*1.004,u=Math.min(W,1500),lit=.35+1.75*p;
    x.setTransform(dpr,0,0,dpr,0,0);x.globalCompositeOperation="source-over";x.clearRect(0,0,W,H);
    /* atmosphere: brightest at the edge, gone by a fifth of a radius out */
    x.fillStyle=rad(cx,cy,r*.998,r*1.22,[[0,"rgba(120,166,232,.95)"],[.05,"rgba(84,124,186,.72)"],[.16,"rgba(48,74,116,.46)"],[.42,"rgba(24,38,62,.22)"],[1,"rgba(8,14,24,0)"]]);
    x.beginPath();x.rect(0,0,W,H);x.moveTo(cx+r,cy);x.arc(cx,cy,r,0,6.2832,true);x.fill("evenodd");
    /* a thin crescent of light falling on the ground */
    x.save();x.beginPath();x.arc(cx,cy,r,0,6.2832);x.clip();x.fillStyle=rad(cx,cy,r*.90,r,[[0,"rgba(40,66,108,0)"],[.72,"rgba(52,84,136,.16)"],[1,"rgba(150,192,250,.62)"]]);x.fillRect(0,0,W,H);x.restore();
    /* keep only what the spark has reached so far, then cool what it left behind down to the page's own glow */
    x.globalCompositeOperation="destination-in";x.fillStyle=rad(sx,sy,0,H*lit,[[0,"rgba(0,0,0,1)"],[.22,"rgba(0,0,0,.80)"],[.55,"rgba(0,0,0,"+(.16+.24*p).toFixed(3)+")"],[1,"rgba(0,0,0,"+(.02+.20*p).toFixed(3)+")"]]);x.fillRect(0,0,W,H);
    x.globalCompositeOperation="lighter";
    var b=cl(t/160)*(1-cl((p-.93)/.07)),f=1+.5*Math.sin(Math.PI*p);
    if(b>0){
      x.globalAlpha=b;
      x.fillStyle=rad(sx,sy,0,u*.17*f,[[0,"rgba(150,190,255,.50)"],[.18,"rgba(110,156,232,.22)"],[.5,"rgba(70,110,180,.07)"],[1,"rgba(40,70,130,0)"]]);x.fillRect(0,0,W,H);
      /* short tail hugging the curve */
      x.lineCap="butt";for(var i=0,n=40,L=(a0-a1)*.24*Math.sin(Math.PI*p);i<n;i++){var k=1-i/n;x.strokeStyle="rgba(196,220,255,"+(.62*k*k).toFixed(3)+")";x.lineWidth=.5+2.6*k;x.beginPath();x.arc(cx,cy,r*1.004,Math.PI-(a+L*(i+1.15)/n),Math.PI-(a+L*i/n));x.stroke()}
      x.fillStyle=rad(sx,sy,0,15*f,[[0,"rgba(255,255,255,1)"],[.24,"rgba(236,244,255,.95)"],[.5,"rgba(160,198,255,.35)"],[1,"rgba(120,166,232,0)"]]);x.beginPath();x.arc(sx,sy,15*f,0,6.2832);x.fill();
      x.globalAlpha=1}
    var fd=cut?cl((now-cut)/260):io((t-HOLD)/FADE);c.style.opacity=(1-fd).toFixed(3);
    if(fd<1)requestAnimationFrame(draw);else end();
  }
  function skip(){if(!cut&&t0!=null)cut=performance.now()}
  ["pointerdown","keydown","wheel","touchstart"].forEach(function(e){addEventListener(e,skip,{once:true,passive:true})});
  addEventListener("resize",size);
  requestAnimationFrame(draw);
  setTimeout(end,HOLD+FADE+900);
})();
