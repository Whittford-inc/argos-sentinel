/* Argos Sentinel: "first light", the opening on Pulse and the home page. From black, a spark climbs the edge of the
   Earth and the atmosphere lights up behind it; the curve sits exactly where Pulse draws its globe, so it dissolves into the page.
   No libraries, no network. Clock-driven, so dropped frames never slow it. Skipped for reduced motion; any click, key or scroll
   ends it early. Plays on every fresh open; ?intro=1 forces it.
   Reloading Pulse, or coming back to it from inside the site, gets the short "feed sweep" below instead.
   (The file and window.__argosBlinkMs keep their old names because the compiled map page and argos_fx.js use them.
   __argosBlinkMs = when the page underneath should start its own reveal.) */
(function(){
  /* feed sweep: a band of light scans down a fine globe grid while a wave raises one mark per data feed along the orbit,
     both in the exact place Pulse then draws them. It repeats until the data is in and always finishes the pass it is on. */
  function sweep(){
    if(!/(^\/$|\/pulse\.html$)/i.test(location.pathname)||window.__argosSweep)return;window.__argosSweep=1;
    var root=document.documentElement,PASS=950,FADE=650,c=document.createElement("canvas"),x=c.getContext("2d"),W,H,d=Math.min(2,window.devicePixelRatio||1),N=60,t0=null,from=0,out=0;
    c.id="argos-sweep";c.setAttribute("aria-hidden","true");c.style.cssText="position:fixed;left:0;top:0;width:100vw;height:100vh;z-index:0;pointer-events:none";
    try{N=Math.max(20,Math.min(160,+localStorage.getItem("pulse_feeds_n")||60))}catch(_){}
    function size(){W=innerWidth;H=innerHeight;c.width=Math.round(W*d);c.height=Math.round(H*d)}
    size();addEventListener("resize",size);
    root.classList.add("argos-load");setTimeout(open,4000);function open(){root.classList.remove("argos-load")}   /* pulse.css holds the text back */
    /* same geometry as resize() and orbit() in pulse.html */
    var ph,R,CX,CY,T=.42,ct=Math.cos(T),st=Math.sin(T);
    function geo(){ph=W<=760;R=ph?W*.80:Math.max(W*.44,H*.60);CX=ph?W*.84:W*.365+R;CY=ph?H*.245:H*(root.hasAttribute("data-wall")?.44:.42)}
    function pt(la,lo){var cl=Math.cos(la),X=cl*Math.sin(lo),Y=Math.sin(la),Z=cl*Math.cos(lo);return[CX+X*R,CY-(Y*ct-Z*st)*R,Y*st+Z*ct]}
    function line(f){var on=0;for(var i=0;i<=72;i++){var p=f(i/72);if(p[2]>0){if(on)x.lineTo(p[0],p[1]);else x.moveTo(p[0],p[1]);on=1}else on=0}}
    /* the grid: every 15 degrees, turning very slowly */
    function grid(turn){x.beginPath();var k;for(k=-75;k<=75;k+=15)(function(a){line(function(v){return pt(a,v*6.2832)})})(k*.0174533);
      for(k=0;k<360;k+=15)(function(o){line(function(v){return pt((v-.5)*3.1416,o)})})(k*.0174533+turn);x.stroke()}
    function orbit(u){var q=R*1.042,
      as=function(y){return Math.asin(Math.max(-.98,Math.min(.98,(y-CY)/q)))},a=as(ph?76:80),b=as(ph?H*.56:H-136),t=a+(b-a)*u;return[CX+R*.012-Math.cos(t)*q,CY+Math.sin(t)*q,-Math.cos(t),Math.sin(t)]}
    function frame(now){
      if(!c.parentNode){var at=document.getElementById("orb");if(!at){requestAnimationFrame(frame);return}at.parentNode.insertBefore(c,at)}
      if(t0==null)t0=now;var t=now-t0,pass=Math.floor(t/PASS),v=(t%PASS)/PASS,i,p;
      if(!out&&pass>from){if(window.__pzReady){out=now;open()}from=pass}
      if(out&&now-out>FADE){removeEventListener("resize",size);c.parentNode.removeChild(c);return}
      var h=out?2:-.12+1.24*(v*v*(3-2*v)),seen=pass>0||out;
      x.setTransform(d,0,0,d,0,0);x.clearRect(0,0,W,H);c.style.opacity=out?String(1-(now-out)/FADE):"1";
      geo();
      if(!out){var y=orbit(h)[1],B=H*.46,F=H*.10,y0=y-B,g=x.createLinearGradient(0,y0,0,y+F),z=B/(B+F),lo=seen?.13:0;
        g.addColorStop(0,"rgba(122,167,224,.13)");g.addColorStop(z*.5,"rgba(128,170,228,.24)");g.addColorStop(z*.86,"rgba(168,200,246,.55)");g.addColorStop(z,"rgba(214,230,255,.85)");g.addColorStop(1,"rgba(122,167,224,"+lo+")");
        x.save();x.beginPath();x.arc(CX,CY,R,0,6.2832);x.clip();
        /* the light itself: soft on both sides, stronger toward the edge of the globe like the page's own atmosphere */
        var a=x.createLinearGradient(0,y0,0,y+F);a.addColorStop(0,"rgba(70,110,180,0)");a.addColorStop(z*.6,"rgba(80,122,194,.08)");a.addColorStop(z*.95,"rgba(104,150,224,.24)");a.addColorStop(1,"rgba(90,135,210,0)");x.fillStyle=a;x.fillRect(0,y0,W,B+F);
        x.strokeStyle=g;x.lineWidth=.9;grid(t*.00012);x.restore();
        x.strokeStyle=g;for(i=0;i<4;i++){x.globalAlpha=[1,.30,.16,.07][i];x.lineWidth=[1.5,6,14,28][i];x.beginPath();x.arc(CX,CY,R,0,6.2832);x.stroke()}x.globalAlpha=1}
      else{x.strokeStyle="rgba(122,167,224,.13)";x.lineWidth=.9;grid(t*.00012)}
      x.strokeStyle="rgba(150,180,225,.38)";x.lineWidth=1;x.beginPath();
      for(i=0;i<=120;i++){var u=-.12+1.24*i/120;if(!seen&&u>h)break;p=orbit(u);if(i)x.lineTo(p[0],p[1]);else x.moveTo(p[0],p[1])}x.stroke();
      for(i=0;i<N;i++){var k=(i+.5)/N,g=h-k;if(g<0&&!seen)continue;
        var w=g>=0?Math.exp(-g*13):Math.exp(-g*g*900),L=3+(W<=760?15:24)*w;p=orbit(k);
        x.strokeStyle="rgba("+Math.round(170+66*w)+","+Math.round(196+48*w)+","+Math.round(234+21*w)+","+(.45+.55*w).toFixed(3)+")";x.lineWidth=1+.7*w;
        x.beginPath();x.moveTo(p[0],p[1]);x.lineTo(p[0]+p[2]*L,p[1]+p[3]*L);x.stroke()}
      requestAnimationFrame(frame)}
    requestAnimationFrame(frame);
  }
  if(window.__argosBlink)return;window.__argosBlink=1;window.__argosBlinkMs=0;
  try{if(matchMedia("(prefers-reduced-motion: reduce)").matches)return}catch(_){}
  if(!/(^\/$|\/(index|pulse)\.html$|\/$)/i.test(location.pathname))return;
  var again=/[?&]intro=1/.test(location.search);
  /* every fresh open and every reload plays it; moving around inside the site (links, Back) does not */
  try{var nav=(performance.getEntriesByType("navigation")[0]||{}).type,dir=location.origin+location.pathname.replace(/[^\/]*$/,""),ref=document.referrer,
      inside=ref.indexOf(dir)===0&&!/^(index\.html)?([?#]|$)/.test(ref.slice(dir.length));   /* the home page only forwards here, so it does not count */
    if(!again&&(nav==="reload"||nav==="back_forward"||inside)){window.__argosBlinkMs=500;sweep();return}}catch(_){}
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
  function end(){if(done)return;done=1;if(!window.__pzReady)sweep();removeEventListener("resize",size);if(c.parentNode)c.parentNode.removeChild(c)}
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
