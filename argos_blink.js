/* Argos Sentinel: "one line", the opening on Pulse. A single line of light flies in and winds up into a swirl of thousands of
   fine streaks; the swirl wraps itself onto a sphere and becomes the Earth, exactly where Pulse draws its globe; the head of the
   line stays behind as the light that orbits it. About three and three quarter seconds, clock-driven, so dropped frames never slow it.
   No libraries; the only file it reads is pulse_surface.jpg, which Pulse needs anyway. Skipped for reduced motion; any click,
   key or scroll ends it early. The full version plays on the first open of the day; later opens that day start at the swirl and take
   about a second and a half. ?intro=1 forces the full one, ?intro=short the short one. Without WebGL the feed sweep plays instead.
   Reloading Pulse, or coming back to it from inside the site, gets the short "feed sweep" below.
   Shared with pulse.html: __argosBlinkMs (how long its own reveal should wait), __argosOrbU() (where the line's head is on the
   orbit), __argosView (the longitude and latitude its globe faces, in radians).
   (The file and window.__argosBlinkMs keep their old names because the compiled map page and argos_fx.js use them.) */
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
  var again=/[?&]intro=(1|short)\b/.test(location.search);
  /* every fresh open plays it; reloads and moving around inside the site (links, Back) do not */
  try{var nav=(performance.getEntriesByType("navigation")[0]||{}).type,dir=location.origin+location.pathname.replace(/[^\/]*$/,""),ref=document.referrer,
      inside=ref.indexOf(dir)===0&&!/^(index\.html)?([?#]|$)/.test(ref.slice(dir.length));   /* the home page only forwards here, so it does not count */
    if(!again&&(nav==="reload"||nav==="back_forward"||inside)){window.__argosBlinkMs=500;sweep();return}}catch(_){}
  var START=performance.now(),SHORT=/[?&]intro=short\b/.test(location.search),T0,SLOW,READY,root=document.documentElement;
  try{var dn=new Date(),day=dn.getFullYear()+"-"+(dn.getMonth()+1)+"-"+dn.getDate();if(!again&&localStorage.getItem("argos_intro_day")===day)SHORT=true;localStorage.setItem("argos_intro_day",day)}catch(_){}
  /* T0: where on the timeline to start (.95 = the swirl at its fullest). SLOW stretches it all: 1 = 2.5 seconds from the start */
  if(SHORT){T0=.95;SLOW=1;READY=-500}else{T0=0;SLOW=1.5;READY=850*SLOW}
  Object.defineProperty(window,"__argosBlinkMs",{configurable:true,get:function(){return window._it0!=null?Math.max(-600,START+READY-window._it0):READY}});
  var c=document.createElement("canvas");c.id="argos-blink";c.setAttribute("aria-hidden","true");
  c.style.cssText="position:fixed;left:0;top:0;width:100vw;height:100vh;z-index:2147483647;pointer-events:none";
  var gl=c.getContext("webgl",{alpha:true,premultipliedAlpha:true,antialias:false});
  if(!gl){window.__argosBlinkMs;Object.defineProperty(window,"__argosBlinkMs",{value:500,writable:true});sweep();return}
  (document.body||root).appendChild(c);root.classList.add("argos-open","argos-met");
  var W,H,ph,dpr=Math.min(innerWidth<=760?2:1.5,window.devicePixelRatio||1),CX,CY,R;
  function size(){W=innerWidth;H=innerHeight;ph=W<=760;c.width=Math.round(W*dpr);c.height=Math.round(H*dpr);
    /* same geometry as resize() in pulse.html */
    if(ph){R=W*.80;CX=W*.84;CY=H*.245}else{R=Math.max(W*.44,H*.60);CX=W*.365+R;CY=H*.42}}
  size();
  function cl(v){return v<0?0:v>1?1:v}
  function sm(v){v=cl(v);return v*v*(3-2*v)}
  function io(v){v=cl(v);return v*v*v*(v*(v*6-15)+10)}

  /* the line's path around the globe's axis: angle, distance, height. Written twice, here and in the shader. */
  var A1=1.75,AE=-2.18,TURN=11.97;
  function path(t){var q=1-cl(t/A1);return[AE-TURN*Math.pow(q,1.6),1.05+5.6*Math.pow(q,2.4),.55*Math.pow(q,1.5)]}

  var VS=`precision highp float;
attribute vec4 a;attribute vec3 b;
uniform float uT,uFade,uLens,uTilt,uHas,uGain,uZoom;uniform vec2 uC,uRes,uView;uniform float uR;uniform sampler2D uS;
varying vec4 vC;
float sm(float v){v=clamp(v,0.,1.);return v*v*(3.-2.*v);}
void main(){
 /* a: turn offset, sine of latitude, random, random. b: place along the streak 0..1, birth, random */
 float s=b.x,t=uT-s*(.10+.08*a.z),born=b.y;
 float q=1.-clamp(t/1.75,0.,1.);
 float al=-2.18-11.97*pow(q,1.6),ro=1.05+5.6*pow(q,2.4),he=.55*pow(q,1.5);
 float g=sm((t-born)/.55);                              /* peel off the line into the swirl */
 float k=sm((uT-(.92+.24*a.w))/.62);                    /* then settle onto the sphere */
 float rd=1.16+1.75*pow(a.z,1.7);
 float an=al+a.x*g-(1.-k)*g*(rd-1.16)*1.15;
 float r=mix(mix(ro,rd,g),sqrt(1.-a.y*a.y),k),h=mix(mix(he,(a.w-.5)*.10*rd,g),a.y,k);
 an-=s*(.075+.045*uZoom)*k;
 vec3 P=vec3(r*sin(an),h,r*cos(an));
 float ct=cos(uTilt),st=sin(uTilt);vec3 v=vec3(P.x,P.y*ct-P.z*st,P.y*st+P.z*ct);
 /* light from behind bends up and over the dark centre, until the Earth is there to block it */
 float d=length(v.xy),bend=.5*(d+sqrt(d*d+5.0));v.xy*=mix(1.,bend/max(d,.02),uLens*(1.-k)*g*smoothstep(-.75,1.15,-v.z));
 float hid=mix(1.,smoothstep(-.02,.22,v.z),k);
 vec2 px=uC+vec2(v.x,-v.y)*uR;gl_Position=vec4(px.x/uRes.x*2.-1.,1.-px.y/uRes.y*2.,0.,1.);
 float lon=an+uView.x,land=mix(.30,smoothstep(.17,.46,texture2D(uS,vec2(fract(lon/6.2831853+.5),.5-asin(clamp(a.y,-1.,1.))/3.14159265)).r),uHas);
 float heat=clamp(1.75-.62*r,0.,1.);
 vec3 col=mix(vec3(.25,.42,.74),vec3(.84,.91,1.),mix(heat*heat,.30+.55*land,k)*(.55+.45*b.z));
 float A=.05+.62*b.z*b.z;
 A*=mix(.03,1.,g)*mix(.40+.75*heat,.07+1.35*land,k)*hid*(1.-s)*uFade*uGain;
 vC=vec4(col*A,A);}`,
  FS="precision mediump float;varying vec4 vC;void main(){gl_FragColor=vec4(vC.rgb,0.);}",
  /* the line itself and its glowing head, in pixels */
  VL="precision highp float;attribute vec4 p;attribute float w;uniform vec2 uRes;varying vec3 v;void main(){v=vec3(p.zw,w);gl_Position=vec4(p.x/uRes.x*2.-1.,1.-p.y/uRes.y*2.,0.,1.);}",
  FL="precision highp float;varying vec3 v;uniform float uM;void main(){vec3 c;if(uM>1.5){float r=length(v.xy)*1.35,d=max(0.,r-1.),l=.30+.70*smoothstep(-.35,.95,dot(v.xy/max(length(v.xy),.001),normalize(vec2(-1.,.12))));c=(vec3(.128,.180,.254)*exp(-d*24.)+vec3(.044,.066,.102)*exp(-d*8.)*(1.-smoothstep(1.2,1.35,r)))*l*1.5*v.z*smoothstep(.994,1.002,r);}else if(uM<.5){float y=abs(v.y);c=(vec3(.95,.98,1.)*exp(-y*y*150.)+vec3(.34,.50,.80)*exp(-y*y*9.)*.42)*v.z;}else{float r=length(v.xy);c=(vec3(1.)*smoothstep(.155,.095,r)+vec3(.47,.62,.90)*.55*pow(max(0.,1.-r),2.4))*v.z;}gl_FragColor=vec4(c,0.);}";
  function prog(v,f){var p=gl.createProgram();[[gl.VERTEX_SHADER,v],[gl.FRAGMENT_SHADER,f]].forEach(function(q){var o=gl.createShader(q[0]);gl.shaderSource(o,q[1]);gl.compileShader(o);gl.attachShader(p,o)});gl.linkProgram(p);return gl.getProgramParameter(p,gl.LINK_STATUS)?p:null}
  var P1=prog(VS,FS),P2=prog(VL,FL);
  if(!P1||!P2){root.classList.remove("argos-open");c.parentNode.removeChild(c);Object.defineProperty(window,"__argosBlinkMs",{value:500,writable:true});sweep();return}
  var N=ph?6000:14000,SEG=13,data=new Float32Array(N*SEG*2*7),n=0,seed=7;
  function rnd(){seed=(seed*16807)%2147483647;return seed/2147483647}
  for(var i=0;i<N;i++){var o=[rnd()*6.2831853,rnd()*2-1,rnd(),rnd()],bo=.16+.86*Math.pow(rnd(),.8),br=rnd();
    for(var k=0;k<SEG;k++)for(var e=0;e<2;e++){data[n++]=o[0];data[n++]=o[1];data[n++]=o[2];data[n++]=o[3];data[n++]=(k+e)/SEG;data[n++]=bo;data[n++]=br}}
  var B1=gl.createBuffer(),B2=gl.createBuffer();gl.bindBuffer(gl.ARRAY_BUFFER,B1);gl.bufferData(gl.ARRAY_BUFFER,data,gl.STATIC_DRAW);data=null;
  var LN=130,line=new Float32Array((LN+1)*2*5),dot=new Float32Array(20);
  function loc(p,l){var o={};l.forEach(function(q){o[q]=gl.getUniformLocation(p,q)});return o}
  var U1=loc(P1,["uT","uFade","uLens","uTilt","uHas","uGain","uZoom","uC","uRes","uView","uR","uS"]),U2=loc(P2,["uRes","uM"]),
      a1=gl.getAttribLocation(P1,"a"),b1=gl.getAttribLocation(P1,"b"),p2=gl.getAttribLocation(P2,"p"),w2=gl.getAttribLocation(P2,"w");
  /* land and sea, so the streaks that land on continents are the bright ones */
  var tex=gl.createTexture(),has=0;gl.bindTexture(gl.TEXTURE_2D,tex);gl.texImage2D(gl.TEXTURE_2D,0,gl.LUMINANCE,1,1,0,gl.LUMINANCE,gl.UNSIGNED_BYTE,new Uint8Array([60]));
  [[gl.TEXTURE_MIN_FILTER,gl.LINEAR],[gl.TEXTURE_MAG_FILTER,gl.LINEAR],[gl.TEXTURE_WRAP_S,gl.CLAMP_TO_EDGE],[gl.TEXTURE_WRAP_T,gl.CLAMP_TO_EDGE]].forEach(function(q){gl.texParameteri(gl.TEXTURE_2D,q[0],q[1])});
  if(gl.getParameter(gl.MAX_VERTEX_TEXTURE_IMAGE_UNITS)>0){var im=new Image();im.onload=function(){if(done)return;var m=document.createElement("canvas");m.width=1024;m.height=512;m.getContext("2d").drawImage(im,0,0,1024,512);
    gl.bindTexture(gl.TEXTURE_2D,tex);gl.texImage2D(gl.TEXTURE_2D,0,gl.LUMINANCE,gl.LUMINANCE,gl.UNSIGNED_BYTE,m);has=1};im.src="pulse_surface.jpg"}
  gl.enable(gl.BLEND);gl.blendFuncSeparate(gl.ONE,gl.ONE,gl.ZERO,gl.ONE);

  /* the orbit, as orbit() in pulse.html */
  function arc(){var q=R*1.042,as=function(y){return Math.asin(Math.max(-.98,Math.min(.98,(y-CY)/q)))},a=as(ph?76:80);return[a,as(ph?H*.56:H-136)-a,q]}
  var UE=.30,TE=2.05;
  function headU(t){return t>TE?UE+(t-TE)*SLOW*6.2832/arc()[1]/60:UE-.62*Math.pow(1-cl((t-1.0)/(TE-1.0)),2.3)}
  window.__argosOrbU=function(){return cut?UE:headU(T0+(performance.now()-START0)/1000/SLOW)};
  function cam(t){var z=io((t-1.10)/.86),r0=Math.min(W,H)*(ph?.23:.25);return{r:r0*Math.pow(R/r0,z),x:W*.5+(CX-W*.5)*z,y:H*.52+(CY-H*.52)*z,z:z}}
  function tilt(t){return .26+(.35+((window.__argosView||[0,.35])[1]-.35)*vk-.26)*sm((t-.85)/.75)}
  /* where the line is at time t, seen by the camera of this frame */
  function at(t,C,ti,lens){var m=path(t),X=m[1]*Math.sin(m[0]),Y=m[2],Z=m[1]*Math.cos(m[0]),y=Y*Math.cos(ti)-Z*Math.sin(ti),z=Y*Math.sin(ti)+Z*Math.cos(ti),
      d=Math.hypot(X,y),f=1+((d+Math.sqrt(d*d+5))/2/Math.max(d,.02)-1)*lens*sm((.75-z)/1.9)*sm((t-.3)/.5),x0=C.x+X*f*C.r,y0=C.y-y*f*C.r,k=io((t-.95)/.75);
    if(k>0){var A=arc(),a=A[0]+A[1]*headU(t);x0+=(C.x+(.012-Math.cos(a)*1.042)*C.r-x0)*k;y0+=(C.y+Math.sin(a)*1.042*C.r-y0)*k}
    return[x0,y0]}
  function quad(x,y,g,a,mode){var m=0;[[-1,-1],[1,-1],[-1,1],[1,1]].forEach(function(q){dot[m++]=x+q[0]*g;dot[m++]=y+q[1]*g;dot[m++]=q[0];dot[m++]=q[1];dot[m++]=a});
    gl.bufferData(gl.ARRAY_BUFFER,dot,gl.DYNAMIC_DRAW);gl.uniform1f(U2.uM,mode);gl.drawArrays(gl.TRIANGLE_STRIP,0,4)}
  var START0=START,t0=null,cut=0,done=0,land0=0,off=0,seen=0,vk=0;   /* vk: eases in once the page says which way its globe faces */
  function show(){root.classList.remove("argos-open")}
  function end(){if(done)return;done=1;show();if(!window.__pzReady)sweep();removeEventListener("resize",size);if(c.parentNode)c.parentNode.removeChild(c);var x=gl.getExtension("WEBGL_lose_context");if(x)x.loseContext()}
  function draw(now){
    if(done)return;if(t0==null){t0=now;START0=now}
    var t=T0+(now-t0)/1000/SLOW;if(!seen&&has&&window.__argosView)seen=t||.001;vk=seen?sm((t-seen)/.35):0;var C=cam(t),ti=tilt(t),lens=1-sm((t-.95)/.6),orb=document.getElementById("orb");
    /* hand over once the page's own Earth is coming up; never wait more than a moment for it */
    if(!land0&&t>1.76&&(window._lit>.12||t>3.2))land0=t;
    var bg=1-sm(land0?(t-land0)/.36:0),fd=1-sm(land0?(t-land0-.20)/.46:0),hf=1;
    if(!off&&land0&&t>land0+.7&&(orb&&orb.className.indexOf("on")>=0||t>land0+4||!window.__pzReady))off=t;
    if(off)hf=1-cl((t-off)/.28);
    /* the page's words wait until the streaks have cleared */
    if(fd<.12||cut||t>5)show();
    if(cut){var q=1-cl((now-cut)/260);bg=Math.min(bg,q);fd=Math.min(fd,q);hf=Math.min(hf,q)}
    if(hf<=0&&fd<=0){end();return}
    gl.viewport(0,0,c.width,c.height);gl.clearColor(0,0,0,bg);gl.clear(gl.COLOR_BUFFER_BIT);
    var vw=window.__argosView||[0,.35];
    if(fd>0){gl.useProgram(P1);gl.bindBuffer(gl.ARRAY_BUFFER,B1);gl.enableVertexAttribArray(a1);gl.vertexAttribPointer(a1,4,gl.FLOAT,false,28,0);gl.enableVertexAttribArray(b1);gl.vertexAttribPointer(b1,3,gl.FLOAT,false,28,16);
      gl.uniform1f(U1.uT,t);gl.uniform1f(U1.uFade,fd);gl.uniform1f(U1.uLens,lens);gl.uniform1f(U1.uTilt,ti);gl.uniform1f(U1.uHas,vk);gl.uniform1f(U1.uZoom,C.z);gl.uniform1f(U1.uGain,(ph?1.1:1)*(.42+2.0*C.z)*(SHORT?sm((t-T0)/.16):1));
      gl.uniform2f(U1.uC,C.x,C.y);gl.uniform2f(U1.uRes,W,H);gl.uniform2f(U1.uView,vw[0],vw[1]);gl.uniform1f(U1.uR,C.r);gl.uniform1i(U1.uS,0);
      gl.drawArrays(gl.LINES,0,N*SEG*2)}
    if(hf>0){var i,L=.50*(1-.55*sm((t-1.4)/.8)),m=0,wd=11,lead=cl((t-T0)/.12);gl.useProgram(P2);gl.uniform2f(U2.uRes,W,H);gl.bindBuffer(gl.ARRAY_BUFFER,B2);
      var pts=[];for(i=0;i<=LN;i++)pts.push(at(t-L*i/LN,C,ti,lens));
      for(i=0;i<=LN;i++){var A=pts[Math.max(0,i-1)],Z=pts[Math.min(LN,i+1)],dx=Z[0]-A[0],dy=Z[1]-A[1],dl=Math.hypot(dx,dy)||1,f=1-i/LN,a=hf*lead*f*f*(t-L*i/LN>0?1:0)*cl(Math.hypot(pts[0][0]-pts[LN][0],pts[0][1]-pts[LN][1])/60);
        for(var sd=-1;sd<2;sd+=2){line[m++]=pts[i][0]-dy/dl*wd*sd;line[m++]=pts[i][1]+dx/dl*wd*sd;line[m++]=0;line[m++]=sd;line[m++]=a}}
      gl.bufferData(gl.ARRAY_BUFFER,line,gl.DYNAMIC_DRAW);
      gl.enableVertexAttribArray(p2);gl.vertexAttribPointer(p2,4,gl.FLOAT,false,20,0);gl.enableVertexAttribArray(w2);gl.vertexAttribPointer(w2,1,gl.FLOAT,false,20,16);
      gl.uniform1f(U2.uM,0);gl.drawArrays(gl.TRIANGLE_STRIP,0,(LN+1)*2);
      quad(pts[0][0],pts[0][1],20,hf*lead,1);
      /* the blue edge of the atmosphere, same falloff as the page's globe */
      var air=sm((t-1.2)/.6)*fd;if(air>0)quad(C.x,C.y,C.r*1.35,air,2)}
    requestAnimationFrame(draw);
  }
  function skip(){if(!cut&&t0!=null)cut=performance.now()}
  ["pointerdown","keydown","wheel","touchstart"].forEach(function(e){addEventListener(e,skip,{once:true,passive:true})});
  addEventListener("resize",size);
  requestAnimationFrame(draw);
  setTimeout(end,12000);
})();
