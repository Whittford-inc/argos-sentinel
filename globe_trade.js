/* Argos map: trade partner lines + highlighted partner countries. Injected by update_map_news.py (patches call window.__argosTr / __argosArcs). */
(function(){
var memo={k:"",v:null};
function T(){var f=window.__ARGOS_INFRA;return f&&f.layers&&f.layers.trade&&f.layers.trade.fl?f.layers.trade:null}
window.__argosTr=function(m,sel,y){
 var t=T();if(!t||!y||!y.trade)return null;
 var ex=null;
 if(m&&m.kind==="pt"&&m.p&&m.p[0]==="trade")ex=m.p[7];
 else if(sel&&t.fl[sel])ex=sel;
 if(!ex||!t.fl[ex])return null;
 if(memo.k===ex)return memo.v;
 var h={};h[ex]=1;t.fl[ex].forEach(function(p){h[p[0]]=1});
 memo={k:ex,v:{x:ex,h:h,f:t.fl[ex],c:t.c[ex]}};return memo.v};
function sl(a,b,u){ // great-circle point between [lon,lat] a and b at fraction u
 var r=Math.PI/180,l1=a[0]*r,p1=a[1]*r,l2=b[0]*r,p2=b[1]*r,
 x1=Math.cos(p1)*Math.cos(l1),y1=Math.cos(p1)*Math.sin(l1),z1=Math.sin(p1),
 x2=Math.cos(p2)*Math.cos(l2),y2=Math.cos(p2)*Math.sin(l2),z2=Math.sin(p2),
 d=Math.acos(Math.max(-1,Math.min(1,x1*x2+y1*y2+z1*z2)))||1e-6,s=Math.sin(d),
 A=Math.sin((1-u)*d)/s,B=Math.sin(u*d)/s,x=A*x1+B*x2,y=A*y1+B*y2,z=A*z1+B*z2;
 return [Math.atan2(y,x)/r,Math.atan2(z,Math.hypot(x,y))/r,d]}
window.__argosArcs=function(tr,xt,ot,K,ce,fS){
 if(!tr||!tr.c)return null;
 var o=[],mx=0;tr.f.forEach(function(p){if(p[3]>mx)mx=p[3]});
 var A=[tr.c[0],tr.c[1]];
 tr.f.forEach(function(p,i){
  var B=[p[1],p[2]],d="",prev=null,N=28,lift=.02+.1*Math.min(1,sl(A,B,0)[2]/Math.PI*1.6);
  for(var k=0;k<=N;k++){var u=k/N,g=sl(A,B,u),P=xt(g[0],g[1],1.004+lift*Math.sin(Math.PI*u));
   if(P.d>=-.05)d+=(prev&&prev.d>=-.05?"L":"M")+ot(P);prev=P}
  if(d)o.push(ce("path",{key:"tl"+i,d:d,fill:"none",stroke:"#ffd23f",strokeOpacity:.75,strokeWidth:(.6+3.4*p[3]/mx)*K,strokeLinecap:"round",pointerEvents:"none"},ce("title",null,tr.c[2]+" to "+p[4]+": US$"+p[3].toFixed(1)+"B")));
  var q=fS(p[1],p[2],1.004);if(q){o.push(ce("circle",{key:"td"+i,cx:q.x,cy:q.y,r:2.6*K,fill:"#ffd23f",stroke:"#05080b",strokeWidth:.5*K,pointerEvents:"none"}));
   if(i<6)o.push(ce("text",{key:"tt"+i,x:q.x+5*K,y:q.y-4*K,fontSize:8*K,fill:"#ffe9a8",pointerEvents:"none"},p[4]+" $"+Math.round(p[3])+"B"))}
 });
 var e=fS(tr.c[0],tr.c[1],1.004);if(e)o.push(ce("circle",{key:"tx",cx:e.x,cy:e.y,r:4*K,fill:"#ff6a3d",stroke:"#fff",strokeWidth:.8*K,pointerEvents:"none"}));
 return ce.apply(null,["g",{key:"trade-arcs"}].concat(o))};
})();
