/* Every page: the logo eye shies away from the pointer and runs to the far side of the page. */
(function(){
  if(window.__argosDodge)return;window.__argosDodge=1;
  if(matchMedia("(prefers-reduced-motion: reduce)").matches)return;
  var st=document.createElement("style");
  st.textContent=".brand:hover .eyeo{animation:none!important}header .eyeo,header[data-brand] h1 svg,.top h1 .leye{position:relative;z-index:2147482000;transition:translate .85s cubic-bezier(.2,.9,.25,1.15);will-change:translate}";
  document.head.appendChild(st);
  var tx=0,ty=0,busy=0,back=0;
  function eye(){return document.querySelector("header .eyeo, header[data-brand] h1 svg, .top h1 .leye")}
  function flee(x,y){
    var e=eye();if(!e||busy)return;var r=e.getBoundingClientRect(),cx=r.left+r.width/2,cy=r.top+r.height/2,m=48;
    var nx=Math.min(innerWidth-m,Math.max(m,innerWidth-x)),ny=Math.min(innerHeight-m,Math.max(m+70,innerHeight-y));
    if(Math.hypot(nx-x,ny-y)<260){nx=x<innerWidth/2?innerWidth-m:m}   /* never land near the pointer */
    tx+=nx-cx;ty+=ny-cy;e.style.translate=tx.toFixed(0)+"px "+ty.toFixed(0)+"px";
    busy=1;setTimeout(function(){busy=0},500);
    clearTimeout(back);back=setTimeout(function(){tx=0;ty=0;e.style.translate="0 0"},7000);   /* wanders home when left alone */
  }
  function near(ev){var e=eye();if(!e)return;var r=e.getBoundingClientRect(),p=14;
    if(ev.clientX>r.left-p&&ev.clientX<r.right+p&&ev.clientY>r.top-p&&ev.clientY<r.bottom+p)flee(ev.clientX,ev.clientY)}
  document.addEventListener("pointermove",near,{passive:true});
  document.addEventListener("pointerdown",near,{passive:true});
})();
