/* Argos Sentinel: synthesized "assistant interface" sound design for the Pulse (home) page, in the spirit of a sci-fi HUD.
   Web Audio only: no sound files, no speech, no network. Boot sequence on page load (or on your first click/key if the browser
   blocks sound), quiet hover ticks and click blips on links and buttons. Button in the globe controls: Sound on/off (remembered). */
(function(){
if(window.__argosSnd)return;window.__argosSnd=1;
var KEY="argos_sound",on=function(){try{return localStorage.getItem(KEY)==="on"}catch(e){return false}};  /* off unless the visitor turns it on */
var loadT=Date.now(),played=false,ctx=null,bus=null,lastTick=0;
function ensure(){
 if(ctx)return true;var AC=window.AudioContext||window.webkitAudioContext;if(!AC)return false;
 try{ctx=new AC()}catch(e){return false}
 var m=ctx.createGain();m.gain.value=0.55;m.connect(ctx.destination);
 var d=ctx.createDelay(1);d.delayTime.value=0.17;var fb=ctx.createGain();fb.gain.value=0.32;var wet=ctx.createGain();wet.gain.value=0.35;
 var lp=ctx.createBiquadFilter();lp.type="lowpass";lp.frequency.value=3200;
 d.connect(lp);lp.connect(fb);fb.connect(d);lp.connect(wet);wet.connect(m);
 bus={dry:m,echo:d};return true;
}
function tone(type,f0,f1,t,dur,vol,echo,filt){
 var o=ctx.createOscillator(),g=ctx.createGain();o.type=type;o.frequency.setValueAtTime(f0,t);
 if(f1&&f1!==f0)o.frequency.exponentialRampToValueAtTime(f1,t+dur);
 g.gain.setValueAtTime(0.0001,t);g.gain.exponentialRampToValueAtTime(vol,t+Math.min(0.02,dur/3));g.gain.exponentialRampToValueAtTime(0.0001,t+dur);
 var n=o;if(filt){var f=ctx.createBiquadFilter();f.type="lowpass";f.frequency.setValueAtTime(filt[0],t);f.frequency.exponentialRampToValueAtTime(filt[1],t+dur);o.connect(f);n=f}
 n.connect(g);g.connect(bus.dry);if(echo)g.connect(bus.echo);o.start(t);o.stop(t+dur+0.05);
}
var nB2=null;
function nz(t,dur,f0,f1,type,vol,q,a){ /* filtered noise burst or swell */
 if(!nB2){nB2=ctx.createBuffer(1,ctx.sampleRate*3,ctx.sampleRate);var d=nB2.getChannelData(0),l=0;for(var i=0;i<d.length;i++){l=(l+0.02*(Math.random()*2-1))/1.02;d[i]=l*3.5}}
 var s=ctx.createBufferSource(),f=ctx.createBiquadFilter(),g=ctx.createGain();s.buffer=nB2;f.type=type;f.Q.value=q||1;
 f.frequency.setValueAtTime(f0,t);if(f1&&f1!==f0)f.frequency.exponentialRampToValueAtTime(f1,t+dur);
 var at=a||Math.min(0.05,dur/3);g.gain.setValueAtTime(0.0001,t);g.gain.exponentialRampToValueAtTime(vol,t+at);g.gain.exponentialRampToValueAtTime(0.0001,t+dur);
 s.connect(f);f.connect(g);g.connect(bus.dry);s.start(t,Math.random()*1.5);s.stop(t+dur+0.05);
}
function boot(){ /* realistic: systems spooling up, relays, servo ticks, a quiet lock-on. No musical scale. */
 var t=ctx.currentTime+0.05;
 nz(t,0.12,260,120,"lowpass",0.9,0.7);                                   /* relay clunk */
 nz(t+0.05,2.3,70,420,"lowpass",0.55,0.8,1.4);                            /* power rumble swelling */
 tone("sine",42,78,t+0.05,2.2,0.5,false);                                 /* deep hum */
 tone("sine",110,470,t+0.3,1.9,0.07,false,[400,1400]);                    /* turbine spool-up */
 tone("sine",55,235,t+0.3,1.9,0.05,false);                                /* its sub-octave */
 nz(t+0.5,1.6,900,3800,"bandpass",0.05,3,0.9);                            /* faint rising air/electronics hiss */
 var ticks=[0.55,0.72,0.8,1.05,1.3,1.38,1.62,1.9];
 ticks.forEach(function(d,i){nz(t+d,0.025,3200+(i%3)*900,2400,"bandpass",0.12,6)}); /* servo / relay ticks */
 [[0.85,1210],[1.2,1870],[1.55,1490],[1.8,2430]].forEach(function(p){tone("sine",p[1],p[1],t+p[0],0.045,0.045,false)}); /* soft telemetry pings, off-scale */
 nz(t+2.0,0.1,200,90,"lowpass",0.7,0.7);                                  /* lock clunk */
 tone("sine",620,600,t+2.02,0.5,0.07,true);                               /* one quiet confirm tone */
 tone("sine",42,30,t+2.0,0.9,0.3,false);                                  /* low settle */
}
function tick(){if(!ctx||ctx.state!=="running"||!on())return;var n=Date.now();if(n-lastTick<70)return;lastTick=n;var t=ctx.currentTime;tone("sine",2600,2200,t,0.04,0.07,false)}
function click(){if(!ctx||ctx.state!=="running"||!on())return;var t=ctx.currentTime;tone("sine",880,880,t,0.09,0.16,true);tone("sine",1320,1320,t+0.06,0.16,0.16,true)}
function chime(force){
 if((played&&!force)||!on())return;if(!ensure())return;
 var go=function(){if(ctx.state!=="running")return;if(played&&!force)return;played=true;boot()};
 if(ctx.state==="running"){go();return}
 var p=ctx.resume&&ctx.resume();if(p&&p.then)p.then(go,function(){});
}

function ok(){return ctx&&ctx.state==="running"&&on()}
function whoosh(){if(!ok())return;var t=ctx.currentTime;tone("sawtooth",180,1400,t,0.35,0.09,true,[300,5000]);tone("sine",660,990,t+0.12,0.2,0.1,true)}
function layOn(){if(!ok())return;var t=ctx.currentTime;tone("sine",660,660,t,0.1,0.15,true);tone("sine",990,990,t+0.07,0.1,0.15,true);tone("sine",1480,1480,t+0.14,0.2,0.15,true)}
function layOff(){if(!ok())return;var t=ctx.currentTime;tone("sine",1480,1480,t,0.1,0.14,true);tone("sine",990,990,t+0.07,0.1,0.14,true);tone("sine",495,495,t+0.14,0.22,0.14,true)}
function refresh(){if(!ok())return;var t=ctx.currentTime;tone("sine",400,1800,t,0.3,0.1,true);tone("sine",1800,1800,t+0.3,0.12,0.12,true)}
function ping(){if(!ok()||document.hidden)return;var t=ctx.currentTime;tone("sine",1400,1380,t,0.9,0.07,true)}
function alertTone(){if(!ok())return;var t=ctx.currentTime;for(var i=0;i<3;i++){tone("square",1046.5,1046.5,t+i*0.2,0.1,0.1,true);tone("square",784,784,t+i*0.2+0.1,0.1,0.1,true)}}
function extras(){
 var lay=document.getElementById("lay");
 if(lay)lay.addEventListener("click",function(e){var b=e.target.closest&&e.target.closest("button");if(!b)return;setTimeout(function(){b.classList.contains("on")?layOn():layOff()},0)},true);
 ["pt","mnews","focus"].forEach(function(id){var el=document.getElementById(id);if(!el)return;var was=!!(el.offsetWidth||el.className.indexOf("on")>-1||el.className.indexOf("open")>-1);
  new MutationObserver(function(){var now=!!(el.className.indexOf("on")>-1||el.className.indexOf("open")>-1||el.className.indexOf("show")>-1);if(now&&!was)whoosh();was=now}).observe(el,{attributes:true,attributeFilter:["class"]})});
 var f=document.getElementById("foot"),lastR=0;
 if(f)new MutationObserver(function(){var n=Date.now();if(n-lastR>60000&&n-loadT>8000){lastR=n;refresh()}}).observe(f,{childList:true,characterData:true,subtree:true});
 window.argosSndAlert=alertTone;window.argosSndWhoosh=whoosh;
}

/* Alien ship (plays with the moon-click flyby, about 7.4 s): warbling arrival, eerie theremin hover with chirp "speech", rising exit. */
function fm(t,dur,fc,fcEnd,modF,modD,vol,echo){
 var c=ctx.createOscillator(),m=ctx.createOscillator(),md=ctx.createGain(),g=ctx.createGain();
 c.type="sine";m.type="sine";c.frequency.setValueAtTime(fc,t);if(fcEnd&&fcEnd!==fc)c.frequency.exponentialRampToValueAtTime(fcEnd,t+dur);
 m.frequency.setValueAtTime(modF,t);md.gain.setValueAtTime(modD,t);m.connect(md);md.connect(c.frequency);
 g.gain.setValueAtTime(0.0001,t);g.gain.exponentialRampToValueAtTime(vol,t+Math.min(0.25,dur/4));g.gain.setValueAtTime(vol,t+dur*0.75);g.gain.exponentialRampToValueAtTime(0.0001,t+dur);
 c.connect(g);g.connect(bus.dry);if(echo)g.connect(bus.echo);c.start(t);m.start(t);c.stop(t+dur+0.05);m.stop(t+dur+0.05);
}
function alien(){
 if(!ensure())return;var go=function(){if(ctx.state!=="running"||!on())return;var t=ctx.currentTime+0.03;
  fm(t,1.8,1500,420,14,260,0.14,true);                 /* arrival warble, sweeping down */
  fm(t+1.7,3.6,240,300,5.5,26,0.16,true);              /* hover: slow theremin with vibrato */
  fm(t+1.7,3.6,361,452,3.2,40,0.07,true);             /* eerie upper partial */
  tone("sawtooth",70,64,t+1.8,3.4,0.06,false,[180,260]);/* beam hum */
  for(var i=0;i<11;i++){var st=t+2.0+i*0.29+Math.random()*0.08,f=500+Math.random()*1500;fm(st,0.12+Math.random()*0.1,f,f*(Math.random()>.5?1.6:0.6),40,120,0.09,true)} /* alien chatter */
  fm(t+5.2,1.9,300,3200,9,500,0.13,true);              /* departure, rising */
  tone("sine",120,40,t+5.3,1.6,0.25,false);            /* low thrust decay */
 };
 if(ctx.state==="running")go();else{var p=ctx.resume&&ctx.resume();if(p&&p.then)p.then(go,function(){})}
}
function hookUfo(){
 var o=window.argosUfo;if(typeof o!=="function"||o.__snd)return;
 var w=function(){var cv=document.getElementById("ufo"),was=cv&&cv.style.display==="block";var r=o.apply(this,arguments);if(!was&&cv&&cv.style.display==="block")alien();return r};
 w.__snd=1;window.argosUfo=w;
}

/* Eye scuttle: the pupil in the logo glides to a new spot every couple of seconds; each glide gets a quick skittering click run. */
var noiseBuf=null;
function scuttle(dist){
 if(!ok())return;var t=ctx.currentTime;
 if(!noiseBuf){noiseBuf=ctx.createBuffer(1,ctx.sampleRate*0.05,ctx.sampleRate);var d=noiseBuf.getChannelData(0);for(var i=0;i<d.length;i++)d[i]=Math.random()*2-1}
 var n=Math.max(4,Math.min(9,Math.round(4+dist*2))),gap=0.028;
 for(var i=0;i<n;i++){
  var st=t+i*gap+Math.random()*0.01,src=ctx.createBufferSource(),bp=ctx.createBiquadFilter(),g=ctx.createGain();
  src.buffer=noiseBuf;bp.type="bandpass";bp.frequency.value=2600+Math.random()*3200;bp.Q.value=4;
  var v=0.16*(0.5+0.5*Math.sin(i/(n-1||1)*Math.PI));g.gain.setValueAtTime(v,st);g.gain.exponentialRampToValueAtTime(0.0001,st+0.022);
  src.connect(bp);bp.connect(g);g.connect(bus.dry);src.start(st);src.stop(st+0.03);
  if(i%2===0)tone("square",1800+Math.random()*900,1200,st,0.015,0.03,false);
 }
}
function watchEye(){
 var p=document.querySelector(".leye .lp");if(!p)return;
 var px=0,py=0,moving=false,quiet=0,start=null,lastS=0;
 (function f(){
  var m=/translate\(([-\d.]+)px,\s*([-\d.]+)px/.exec(p.style.transform||"");
  if(m){var x=+m[1],y=+m[2],sp=Math.hypot(x-px,y-py);px=x;py=y;
   if(sp>0.06){quiet=0;if(!moving){moving=true;start=[x,y]}}
   else if(moving&&++quiet>6){moving=false;var d=start?Math.hypot(x-start[0],y-start[1]):1,n=Date.now();if(d>0.8&&n-lastS>600){lastS=n;scuttle(d)}}}
  requestAnimationFrame(f)})();
}

/* Diagnostic: "Test" plays a plain loud beep two ways (Web Audio, then a tiny WAV through an audio element) and shows what the browser reports. */
function wavUrl(){var sr=22050,n=sr*0.5,b=new ArrayBuffer(44+n*2),v=new DataView(b),w=function(o,t){for(var i=0;i<t.length;i++)v.setUint8(o+i,t.charCodeAt(i))};
 w(0,"RIFF");v.setUint32(4,36+n*2,true);w(8,"WAVEfmt ");v.setUint32(16,16,true);v.setUint16(20,1,true);v.setUint16(22,1,true);v.setUint32(24,sr,true);v.setUint32(28,sr*2,true);v.setUint16(32,2,true);v.setUint16(34,16,true);w(36,"data");v.setUint32(40,n*2,true);
 for(var i=0;i<n;i++){var e=Math.min(1,i/800,(n-i)/800);v.setInt16(44+i*2,Math.sin(2*Math.PI*660*i/sr)*20000*e,true)}return URL.createObjectURL(new Blob([b],{type:"audio/wav"}))}
function testBeep(lbl){
 var info=[];try{ensure();info.push("webaudio:"+(ctx?ctx.state:"none"));
  var go=function(){var t=ctx.currentTime+0.02,o=ctx.createOscillator(),g=ctx.createGain();o.frequency.value=660;g.gain.value=0.5;o.connect(g);g.connect(ctx.destination);o.start(t);o.stop(t+0.4)};
  if(ctx.state==="running")go();else ctx.resume().then(go)}catch(e){info.push("webaudio error:"+e)}
 setTimeout(function(){var a=new Audio(wavUrl());a.volume=1;var p=a.play();if(p&&p.then)p.then(function(){lbl.textContent="Test: beep 1 (Web Audio) then beep 2 (audio element) played"},function(e){lbl.textContent="Test: audio element blocked: "+e.name})},700);
 lbl.textContent="Test: "+info.join(", ")+" (expect 2 beeps)";
}

/* Satellite ping: a clean sonar ping each time the satellite comes round into view from behind the planet. */
function satPing(){if(!ok())return;var t=ctx.currentTime;tone("sine",1760,1740,t,1.1,0.16,true);tone("sine",3520,3500,t,0.35,0.03,false)}
function watchSat(){
 var was=false;(function f(){var s=window._sat,v=!!(s&&s.vis&&s.al>0.5&&!document.hidden);if(v&&!was)satPing();was=v;requestAnimationFrame(f)})();
}

function shoot(){if(!ok())return;var t=ctx.currentTime;tone("sine",5200,900,t,0.9,0.05,true);tone("sine",7800,1400,t+0.02,0.7,0.02,false);nz(t,0.9,7000,1500,"bandpass",0.03,2)}
function btn(){
 var b=document.createElement("button");b.type="button";b.id="argos-snd";
 b.style.cssText="position:fixed;left:12px;bottom:12px;z-index:2147482000;font:500 12px/1 system-ui,-apple-system,Segoe UI,sans-serif;padding:8px 12px;min-height:32px;border-radius:99px;border:1px solid rgba(128,128,128,.4);background:rgba(20,20,24,.72);color:#f5f5f7;cursor:pointer;backdrop-filter:blur(6px)";
 var paint=function(){b.textContent="Sound: "+(on()?"on":"off");b.setAttribute("aria-pressed",on()?"true":"false");b.setAttribute("aria-label","Interface sounds "+(on()?"on, click to turn off":"off, click to turn on"))};
 b.onclick=function(){try{localStorage.setItem(KEY,on()?"off":"on")}catch(e){}paint();if(on())chime(true)};
 paint();var slot=document.getElementById("sndslot");if(slot){b.style.cssText="";slot.appendChild(b)}else document.body.appendChild(b);
}
var SEL="a,button,[role=button],.pnav a,.lay button";
function ui(){
 document.addEventListener("mouseover",function(e){var t=e.target&&e.target.closest&&e.target.closest(SEL);if(t&&t.id!=="argos-snd")tick()},true);
 document.addEventListener("click",function(e){var t=e.target&&e.target.closest&&e.target.closest(SEL);if(t&&t.id!=="argos-snd"&&t.textContent.indexOf("Play")<0){if(t.closest(".pnav"))whoosh();else if(!t.closest("#lay"))click()}},true);
}
function arm(){var h=function(){chime();if(played||ctx&&ctx.state==="running"){["pointerdown","keydown","touchstart"].forEach(function(e){removeEventListener(e,h,true)})}};
 ["pointerdown","keydown","touchstart"].forEach(function(e){addEventListener(e,h,true)})}
function start(){btn();ui();extras();hookUfo();watchSat();window.argosSndAlien=alien;window.argosSndShoot=shoot;chime();if(!played)arm()}
if(document.readyState==="loading")document.addEventListener("DOMContentLoaded",start);else start();
})();
