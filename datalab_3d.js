/* Argos Sentinel Data Lab: 3D view of the relationship diagram.
   Reads the diagram that datalab_search.js has already drawn (nodes, links, colours, filters, depth) and shows the same items in a
   3D scene you can spin, tilt and zoom. Two layouts: "Cloud" (a 3D force layout, linked items sit close) and "Sphere" (the same items on
   the surface of a globe, your search in the middle). Click an item to see its evidence below, double-click to make it the new centre:
   those clicks are passed to the normal diagram, so everything behaves the same. Nothing is fetched; no data leaves the page. */
(function(){
var KEY="argos.dl.3d",KM="argos.dl.3dmode",LS=function(k,v){try{if(v===undefined)return localStorage.getItem(k);localStorage.setItem(k,v)}catch(e){return null}};
var reduce=window.matchMedia&&matchMedia("(prefers-reduced-motion: reduce)").matches;
var $=function(i){return document.getElementById(i)};
var DOCC="#C6F24E",CLC="#FF9F2E";try{var _cs=getComputedStyle(document.documentElement);DOCC=_cs.getPropertyValue("--a-iris").trim()||DOCC;CLC=_cs.getPropertyValue("--a-orange").trim()||CLC}catch(e){}
var S={yaw:.6,pitch:-.35,zoom:1,auto:!reduce,mode:LS(KM)==="sphere"?"sphere":"cloud"},scene=null,raf=0,busy=false;
function on(){return LS(KEY)==="1"}
function lab(g){var a=g.getAttribute("aria-label")||"",m=/^[^:]*:\s*(.*?),\s*named in/.exec(a);return m?m[1]:a}
function read(svg){
 var nodes=[],ix={},gs=svg.querySelectorAll("g.sx-n");
 gs.forEach(function(g){var c=g.querySelector("circle");if(!c)return;var k=g.getAttribute("data-k"),x=+c.getAttribute("cx"),y=+c.getAttribute("cy"),h=/sx-h(\d)/.exec(g.getAttribute("class")||"");
  var n={k:k,l:lab(g),x:x,y:y,r:+c.getAttribute("r")||6,f:c.getAttribute("fill")||"#8aa",hop:h?+h[1]:1,c:c.getAttribute("stroke")==="#fff",el:g};
  ix[c.getAttribute("cx")+","+c.getAttribute("cy")]=nodes.length;nodes.push(n)});
 var byk={};nodes.forEach(function(n,i){byk[n.k]=i});
 var edges=[];svg.querySelectorAll("line.sx-e").forEach(function(l){var ka=l.getAttribute("data-a"),kb=l.getAttribute("data-b"),a=ka!=null?byk[ka]:ix[l.getAttribute("x1")+","+l.getAttribute("y1")],b=kb!=null?byk[kb]:ix[l.getAttribute("x2")+","+l.getAttribute("y2")];
  if(a==null||b==null||a===b)return;var cl=l.getAttribute("class")||"";edges.push({a:a,b:b,w:+l.getAttribute("stroke-width")||1,o:+(l.style.getPropertyValue("--c")||.4),doc:/sx-st/.test(cl),cl:/sx-cl/.test(cl),el:l})});
 svg.querySelectorAll("line.sx-usl").forEach(function(l){var a=ix[l.getAttribute("x1")+","+l.getAttribute("y1")],b=ix[l.getAttribute("x2")+","+l.getAttribute("y2")];if(a==null||b==null||a===b)return;edges.push({a:a,b:b,w:3,o:.9,doc:false,cl:false,user:true,el:l})});
 return {nodes:nodes,edges:edges}}
function layout(G){
 var N=G.nodes,n=N.length,mx=0,my=0;N.forEach(function(p){mx+=p.x;my+=p.y});mx/=n;my/=n;var sc=0;N.forEach(function(p){sc=Math.max(sc,Math.hypot(p.x-mx,p.y-my))});sc=100/(sc||1);
 var seed=11;function rnd(){seed=(seed*16807)%2147483647;return (seed-1)/2147483646}
 N.forEach(function(p,i){p.X=(p.x-mx)*sc;p.Y=(p.y-my)*sc;p.Z=(rnd()-.5)*90+(p.hop-1)*14*(rnd()>.5?1:-1);p.vx=p.vy=p.vz=0});
 var it=n>260?70:n>140?140:220,k=Math.sqrt(4*1e5/Math.max(n,8))/1.1,t0=60;
 for(var s=0;s<it;s++){var T=t0*(1-s/it)+1;
  for(var i=0;i<n;i++){var a=N[i];a.dx=a.dy=a.dz=0}
  for(var i=0;i<n;i++){var a=N[i];for(var j=i+1;j<n;j++){var b=N[j],dx=a.X-b.X,dy=a.Y-b.Y,dz=a.Z-b.Z,d2=dx*dx+dy*dy+dz*dz+.01,d=Math.sqrt(d2),f=k*k/d2;dx*=f;dy*=f;dz*=f;a.dx+=dx;a.dy+=dy;a.dz+=dz;b.dx-=dx;b.dy-=dy;b.dz-=dz}}
  G.edges.forEach(function(e){var a=N[e.a],b=N[e.b],dx=a.X-b.X,dy=a.Y-b.Y,dz=a.Z-b.Z,d=Math.sqrt(dx*dx+dy*dy+dz*dz)+.01,f=d/k*(.6+Math.min(2,e.w/3));dx*=f;dy*=f;dz*=f;a.dx-=dx;a.dy-=dy;a.dz-=dz;b.dx+=dx;b.dy+=dy;b.dz+=dz});
  for(var i=0;i<n;i++){var a=N[i];a.dx-=a.X*.02;a.dy-=a.Y*.02;a.dz-=a.Z*.02;var d=Math.sqrt(a.dx*a.dx+a.dy*a.dy+a.dz*a.dz)+.01,m=Math.min(d,T);a.X+=a.dx/d*m;a.Y+=a.dy/d*m;a.Z+=a.dz/d*m}}
 var cx=0,cy=0,cz=0,cn=N.filter(function(p){return p.c})[0];N.forEach(function(p){cx+=p.X;cy+=p.Y;cz+=p.Z});cx/=n;cy/=n;cz/=n;
 if(cn){cx=cn.X;cy=cn.Y;cz=cn.Z}
 var ds=[];N.forEach(function(p){p.X-=cx;p.Y-=cy;p.Z-=cz;ds.push(Math.hypot(p.X,p.Y,p.Z))});ds.sort(function(a,b){return a-b});var ext=ds[Math.min(n-1,Math.floor(.85*n))]||ds[n-1]||1,K=100/ext,cap=1.7;
 N.forEach(function(p){var d0=Math.hypot(p.X,p.Y,p.Z)*K,m=d0>100*cap?100*cap/d0:1;p.cX=p.X*K*m;p.cY=p.Y*K*m;p.cZ=p.Z*K*m;var d=Math.hypot(p.X,p.Y,p.Z)||1,R=p.c?0:100*(.72+.14*Math.min(3,p.hop));p.sX=p.X/d*R;p.sY=p.Y/d*R;p.sZ=p.Z/d*R})}
function sphereFit(G){
 var N=G.nodes,idx=[];N.forEach(function(p,i){if(!p.c)idx.push(i)});var m=idx.length;N.forEach(function(p){p.sX=p.sY=p.sZ=0});if(!m)return;
 idx.sort(function(a,b){return Math.atan2(N[a].Y,N[a].X)-Math.atan2(N[b].Y,N[b].X)});
 var V=idx.map(function(_,j){var y=1-2*(j+.5)/m,r=Math.sqrt(Math.max(0,1-y*y)),t=j*2.399963;return [r*Math.cos(t),y,r*Math.sin(t)]}),pos={};idx.forEach(function(g,j){pos[g]=j});
 for(var s=0;s<120;s++){var T=.12*(1-s/120)+.004,D=V.map(function(){return [0,0,0]});
  for(var i=0;i<m;i++)for(var j=i+1;j<m;j++){var dx=V[i][0]-V[j][0],dy=V[i][1]-V[j][1],dz=V[i][2]-V[j][2],d2=dx*dx+dy*dy+dz*dz+.002,f=2.2/(d2*Math.sqrt(d2)*m);D[i][0]+=dx*f;D[i][1]+=dy*f;D[i][2]+=dz*f;D[j][0]-=dx*f;D[j][1]-=dy*f;D[j][2]-=dz*f}
  G.edges.forEach(function(e){var a=pos[e.a],b=pos[e.b];if(a==null||b==null)return;var dx=V[a][0]-V[b][0],dy=V[a][1]-V[b][1],dz=V[a][2]-V[b][2],f=.12*(.5+Math.min(2,e.w/3))/m*6;D[a][0]-=dx*f;D[a][1]-=dy*f;D[a][2]-=dz*f;D[b][0]+=dx*f;D[b][1]+=dy*f;D[b][2]+=dz*f});
  for(var i=0;i<m;i++){var d=Math.hypot(D[i][0],D[i][1],D[i][2])||1,st=Math.min(d,T)/d;var x=V[i][0]+D[i][0]*st,y=V[i][1]+D[i][1]*st,z=V[i][2]+D[i][2]*st,l=Math.hypot(x,y,z)||1;V[i]=[x/l,y/l,z/l]}}
 idx.forEach(function(g,j){var p=N[g],R=100*(.82+.06*Math.min(3,p.hop));p.sX=V[j][0]*R;p.sY=V[j][1]*R;p.sZ=V[j][2]*R})}
function build(svg){
 var G=read(svg);if(G.nodes.length<2)return false;layout(G);sphereFit(G);
 var w=document.createElement("div");w.id="sx3";w.style.cssText="margin:10px 0";
 w.innerHTML='<div class="sx-tools" role="group" aria-label="3D view controls"><button type="button" class="sx-chip" data-m="cloud">Cloud</button><button type="button" class="sx-chip" data-m="sphere">Sphere</button><button type="button" class="sx-chip" id="sx3-auto">Auto-rotate</button><button type="button" class="sx-chip" id="sx3-reset">Reset view</button><button type="button" class="sx-chip" id="sx3-fs">Full screen</button><button type="button" class="sx-chip" id="sx3-off">Back to 2D</button><span class="sx-m">Drag to spin, scroll to zoom. Click an item for its evidence, double-click to make it the centre.</span></div><div style="position:relative"><canvas id="sx3-cv" role="img" aria-label="3D view of the relationship diagram. The same relationships are listed under the diagram." style="width:100%;height:clamp(600px,82vh,1000px);display:block;border-radius:14px;background:var(--a-sunken,#070708);border:1px solid var(--a-line,rgba(255,248,235,.1));cursor:grab;touch-action:none"></canvas><div id="sx3-tip" style="position:absolute;pointer-events:none;display:none;padding:4px 8px;border-radius:8px;background:rgba(10,14,24,.9);color:#fff;font:12px system-ui;border:1px solid rgba(255,255,255,.2);max-width:260px"></div></div>';
 svg.parentNode.insertBefore(w,svg);svg.style.display="none";svg.setAttribute("data-3d","1");
 var cv=$("sx3-cv"),ctx=cv.getContext("2d"),dpr=Math.min(2,devicePixelRatio||1),W=0,H=0,hover=-1,drag=null,moved=0,vel=0;
 function size(){W=cv.clientWidth;H=cv.clientHeight;cv.width=Math.round(W*dpr);cv.height=Math.round(H*dpr)}size();
 var ro=new ResizeObserver(function(){size()});ro.observe(cv);
 function paintBtns(){w.querySelectorAll("[data-m]").forEach(function(b){b.setAttribute("aria-pressed",String(b.getAttribute("data-m")===S.mode))});$("sx3-auto").setAttribute("aria-pressed",String(S.auto))}
 paintBtns();
 w.querySelectorAll("[data-m]").forEach(function(b){b.onclick=function(){S.mode=b.getAttribute("data-m");LS(KM,S.mode);paintBtns()}});
 $("sx3-auto").onclick=function(){S.auto=!S.auto;paintBtns()};$("sx3-reset").onclick=function(){S.yaw=.6;S.pitch=-.35;S.zoom=1};
 $("sx3-off").onclick=function(){LS(KEY,"0");close()};
 var st=document.createElement("style");st.id="sx3-css";st.textContent="#sx3:fullscreen{background:#070708;padding:12px;overflow:auto;box-sizing:border-box}#sx3:fullscreen #sx3-cv{height:calc(100vh - 96px)!important;border-radius:10px}";if(!$("sx3-css"))document.head.appendChild(st);
 $("sx3-fs").onclick=function(){if(document.fullscreenElement)document.exitFullscreen();else if(w.requestFullscreen)w.requestFullscreen().catch(function(){})};
 document.addEventListener("fullscreenchange",function(){var b=$("sx3-fs");if(b)b.textContent=document.fullscreenElement?"Exit full screen":"Full screen"});
 function dimState(){return G.nodes.map(function(p){return /\bdim\b/.test(p.el.getAttribute("class")||"")})}
 var dimN=dimState(),dimE=G.edges.map(function(e){return /\bdim\b/.test(e.el.getAttribute("class")||"")}),pick=null;
 function sync(){dimN=dimState();dimE=G.edges.map(function(e){return /\bdim\b/.test(e.el.getAttribute("class")||"")})}
 var P=[];
 function frame(){
  if(!document.body.contains(cv)){cancelAnimationFrame(raf);return}
  if(S.auto&&!drag)S.yaw+=.0035;S.yaw+=vel;vel*=.94;
  ctx.setTransform(dpr,0,0,dpr,0,0);ctx.clearRect(0,0,W,H);
  var cy=Math.cos(S.yaw),sy=Math.sin(S.yaw),cp=Math.cos(S.pitch),sp=Math.sin(S.pitch),F=420,sc=Math.min(W,H)/230*S.zoom,sph=S.mode==="sphere";
  P=G.nodes.map(function(p,i){var x=sph?p.sX:p.cX,y=sph?p.sY:p.cY,z=sph?p.sZ:p.cZ,x1=x*cy+z*sy,z1=-x*sy+z*cy,y2=y*cp-z1*sp,z2=y*sp+z1*cp,q=F/(F+z2+120);
   return {x:W/2+x1*sc*q,y:H/2+y2*sc*q,z:z2,q:q,i:i}});
  if(sph){ctx.beginPath();ctx.arc(W/2,H/2,100*sc*.98,0,6.2832);ctx.strokeStyle="rgba(120,170,255,.16)";ctx.lineWidth=1;ctx.stroke();var g=ctx.createRadialGradient(W/2,H/2,0,W/2,H/2,100*sc);g.addColorStop(0,"rgba(80,120,220,.06)");g.addColorStop(1,"rgba(80,120,220,.0)");ctx.fillStyle=g;ctx.fill()}
  G.edges.forEach(function(e,i){var a=P[e.a],b=P[e.b],al=(.12+.5*e.o)*(dimE[i]?.18:1)*Math.min(1,.35+.65*((a.q+b.q)/2-.5)*2.2+.4);ctx.globalAlpha=Math.max(.04,Math.min(.9,al));ctx.strokeStyle=e.user?"#FFD60A":e.doc?DOCC:e.cl?CLC:"#B4B0A8";ctx.setLineDash(e.user?[6,5]:[]);ctx.lineWidth=Math.max(.6,Math.min(3,e.w*.5))*((a.q+b.q)/2+.4);ctx.beginPath();ctx.moveTo(a.x,a.y);ctx.lineTo(b.x,b.y);ctx.stroke();ctx.setLineDash([])});
  var ord=P.slice().sort(function(a,b){return b.z-a.z});ctx.globalAlpha=1;
  ord.forEach(function(p){var n=G.nodes[p.i],r=Math.max(3,n.r*.8*sc*p.q*.5),al=(dimN[p.i]?.2:1)*Math.max(.35,Math.min(1,p.q*1.1));ctx.globalAlpha=al;
   var gr=ctx.createRadialGradient(p.x-r*.3,p.y-r*.3,r*.1,p.x,p.y,r);gr.addColorStop(0,"#fff");gr.addColorStop(.25,n.f);gr.addColorStop(1,n.f);ctx.fillStyle=gr;ctx.beginPath();ctx.arc(p.x,p.y,r,0,6.2832);ctx.fill();if(/\bsel\b/.test(n.el.getAttribute("class")||"")){ctx.beginPath();ctx.arc(p.x,p.y,r+4,0,6.2832);ctx.strokeStyle="#FFD60A";ctx.lineWidth=3;ctx.stroke()}
   if(n.c||p.i===hover||p.i===pick){ctx.lineWidth=2;ctx.strokeStyle="#fff";ctx.stroke()}
   var show=n.c||p.i===hover||p.i===pick||(!dimN[p.i]&&r>7.5&&p.q>.82);
   if(show){ctx.globalAlpha=Math.min(1,al+.2);ctx.fillStyle="#fff";ctx.font=(n.c?"600 ":"500 ")+"11px system-ui,sans-serif";ctx.textAlign="center";var t=n.l.length>28?n.l.slice(0,27)+"…":n.l;ctx.shadowColor="#000";ctx.shadowBlur=4;ctx.fillText(t,p.x,p.y+r+12);ctx.shadowBlur=0}});
  ctx.globalAlpha=1;raf=requestAnimationFrame(frame)}
 frame();
 function hit(mx,my){var best=-1,bd=1e9;P.forEach(function(p){var r=Math.max(6,G.nodes[p.i].r*.8*Math.min(W,H)/230*S.zoom*p.q*.5)+3,d=Math.hypot(p.x-mx,p.y-my);if(d<r&&p.z<bd+0&&(best<0||p.z<P[best].z)){best=p.i;bd=p.z}});return best}
 var tip=$("sx3-tip");
 function pos(e){var r=cv.getBoundingClientRect();return [e.clientX-r.left,e.clientY-r.top]}
 cv.addEventListener("pointerdown",function(e){drag={x:e.clientX,y:e.clientY};moved=0;cv.setPointerCapture(e.pointerId);cv.style.cursor="grabbing"});
 cv.addEventListener("pointermove",function(e){var m=pos(e);if(drag){var dx=e.clientX-drag.x,dy=e.clientY-drag.y;moved+=Math.abs(dx)+Math.abs(dy);S.yaw+=dx*.008;vel=dx*.0008;S.pitch=Math.max(-1.45,Math.min(1.45,S.pitch+dy*.008));drag.x=e.clientX;drag.y=e.clientY;tip.style.display="none";return}
  hover=hit(m[0],m[1]);cv.style.cursor=hover>=0?"pointer":"grab";if(hover>=0){tip.textContent=G.nodes[hover].l;tip.style.display="block";tip.style.left=Math.min(W-200,m[0]+14)+"px";tip.style.top=(m[1]+14)+"px"}else tip.style.display="none"});
 cv.addEventListener("pointerup",function(e){cv.style.cursor="grab";var was=drag;drag=null;if(!was||moved>5)return;var m=pos(e),h=hit(m[0],m[1]);if(h>=0){pick=h;G.nodes[h].el.dispatchEvent(new MouseEvent("click",{bubbles:true,shiftKey:e.shiftKey,ctrlKey:e.ctrlKey,metaKey:e.metaKey}));setTimeout(sync,60)}else{var sv=document.getElementById("sx-svg");if(sv)sv.dispatchEvent(new MouseEvent("click",{bubbles:true}))}});
 cv.addEventListener("dblclick",function(e){var m=pos(e),h=hit(m[0],m[1]);if(h>=0)G.nodes[h].el.dispatchEvent(new MouseEvent("dblclick",{bubbles:true}))});
 cv.addEventListener("pointerleave",function(){hover=-1;tip.style.display="none"});
 cv.addEventListener("wheel",function(e){e.preventDefault();S.zoom=Math.max(.4,Math.min(4,S.zoom*(e.deltaY<0?1.1:1/1.1)))},{passive:false});
 scene={w:w,svg:svg,ro:ro};return true}
function close(){if(scene){cancelAnimationFrame(raf);scene.ro&&scene.ro.disconnect();scene.w.remove();scene.svg.style.display="";scene.svg.removeAttribute("data-3d");scene=null}var b=$("sx3-btn");if(b)b.setAttribute("aria-pressed","false")}
function ensure(){
 if(busy)return;busy=true;try{
  var svg=$("sx-svg");if(!svg)return;
  if(!$("sx3-btn")){var z=$("sx-zi"),row=z&&z.parentNode;if(row){var b=document.createElement("button");b.type="button";b.className="sx-chip";b.id="sx3-btn";b.textContent="3D view";b.setAttribute("aria-pressed",String(on()));b.onclick=function(){if(on()){LS(KEY,"0");close()}else{LS(KEY,"1");b.setAttribute("aria-pressed","true");ensure()}};row.insertBefore(b,row.firstChild)}}
  if(on()&&!svg.getAttribute("data-3d")){if(scene){cancelAnimationFrame(raf);scene.ro&&scene.ro.disconnect();scene=null}var old=$("sx3");if(old)old.remove();build(svg)}
  if(!on()&&svg.getAttribute("data-3d"))close();
  var bb=$("sx3-btn");if(bb)bb.setAttribute("aria-pressed",String(on()))
 }finally{busy=false}}
var t;function tick(){clearTimeout(t);t=setTimeout(ensure,220)}
function start(){var o=$("sx-o");if(!o){setTimeout(start,400);return}new MutationObserver(tick).observe(o,{childList:true,subtree:true});tick()}
if(document.readyState==="loading")document.addEventListener("DOMContentLoaded",start);else start();
})();
