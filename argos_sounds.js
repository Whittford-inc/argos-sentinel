/* Argos Sentinel: interface sounds for every page except Pulse (Pulse has its own, pulse_sound.js).
   Synthesized with the Web Audio API: no sound files, no speech, no network. A short power-on when a page opens, quiet hover ticks and
   click blips, and a signature touch for a few pages (alerts, map, science). Browsers block sound until you click or press a key,
   so a blocked page-open sound plays on your first click. One shared on/off button (bottom left); the choice is remembered everywhere. */
(function(){
if(window.__argosSnd||window.__argosSnd2)return;window.__argosSnd2=1;
var page=(location.pathname.split("/").pop()||"index.html").toLowerCase();if(page==="pulse.html")return;
var KEY="argos_sound",on=function(){try{return localStorage.getItem(KEY)==="on"}catch(e){return false}};  /* off unless the visitor turns it on */
var ctx=null,bus=null,nB=null,played=false,lastTick=0;
function ensure(){
 if(ctx)return true;var AC=window.AudioContext||window.webkitAudioContext;if(!AC)return false;
 try{ctx=new AC()}catch(e){return false}
 var m=ctx.createGain();m.gain.value=0.5;m.connect(ctx.destination);
 var d=ctx.createDelay(1);d.delayTime.value=0.17;var fb=ctx.createGain();fb.gain.value=0.28;var wet=ctx.createGain();wet.gain.value=0.25;
 var lp=ctx.createBiquadFilter();lp.type="lowpass";lp.frequency.value=3000;d.connect(lp);lp.connect(fb);fb.connect(d);lp.connect(wet);wet.connect(m);
 bus={dry:m,echo:d};return true}
function ok(){return ctx&&ctx.state==="running"&&on()}
function tone(type,f0,f1,t,dur,vol,echo,filt){
 var o=ctx.createOscillator(),g=ctx.createGain();o.type=type;o.frequency.setValueAtTime(f0,t);
 if(f1&&f1!==f0)o.frequency.exponentialRampToValueAtTime(f1,t+dur);
 g.gain.setValueAtTime(0.0001,t);g.gain.exponentialRampToValueAtTime(vol,t+Math.min(0.02,dur/3));g.gain.exponentialRampToValueAtTime(0.0001,t+dur);
 var n=o;if(filt){var f=ctx.createBiquadFilter();f.type="lowpass";f.frequency.setValueAtTime(filt[0],t);f.frequency.exponentialRampToValueAtTime(filt[1],t+dur);o.connect(f);n=f}
 n.connect(g);g.connect(bus.dry);if(echo)g.connect(bus.echo);o.start(t);o.stop(t+dur+0.05)}
function nz(t,dur,f0,f1,type,vol,q,a){
 if(!nB){nB=ctx.createBuffer(1,ctx.sampleRate*3,ctx.sampleRate);var d=nB.getChannelData(0),l=0;for(var i=0;i<d.length;i++){l=(l+0.02*(Math.random()*2-1))/1.02;d[i]=l*3.5}}
 var s=ctx.createBufferSource(),f=ctx.createBiquadFilter(),g=ctx.createGain();s.buffer=nB;f.type=type;f.Q.value=q||1;
 f.frequency.setValueAtTime(f0,t);if(f1&&f1!==f0)f.frequency.exponentialRampToValueAtTime(f1,t+dur);
 var at=a||Math.min(0.05,dur/3);g.gain.setValueAtTime(0.0001,t);g.gain.exponentialRampToValueAtTime(vol,t+at);g.gain.exponentialRampToValueAtTime(0.0001,t+dur);
 s.connect(f);f.connect(g);g.connect(bus.dry);s.start(t,Math.random()*1.5);s.stop(t+dur+0.05)}
var hash=0;for(var i=0;i<page.length;i++)hash=(hash*31+page.charCodeAt(i))>>>0;
var base=1100+(hash%1500);                                   /* each page gets its own off-scale ping pitch */
function pageIn(){var t=ctx.currentTime+0.04;
 nz(t,0.08,240,110,"lowpass",0.5,0.7);                       /* relay */
 nz(t+0.03,0.9,70,380,"lowpass",0.3,0.8,0.6);                /* power swell */
 tone("sine",46,70,t+0.03,0.9,0.22,false);                   /* hum */
 tone("sine",120,330,t+0.1,0.8,0.045,false,[300,1100]);      /* spool */
 [0.34,0.52,0.66].forEach(function(d,i){nz(t+d,0.022,3200+i*700,2400,"bandpass",0.09,6)});
 tone("sine",base,base,t+0.58,0.05,0.04,false);tone("sine",base*1.37,base*1.37,t+0.74,0.05,0.035,false);
 var sig=SIG[page];if(sig)sig(t+0.9)}
var SIG={
 "alerts.html":function(t){var n=document.querySelectorAll("#al .card,#al>*").length;if(n>0){tone("sine",880,880,t,0.12,0.09,true);tone("sine",660,660,t+0.16,0.2,0.09,true)}},
 "globe.html":function(t){tone("sine",1600,1580,t,1.0,0.07,true)},
 "science.html":function(t){tone("sine",2300,2400,t,0.5,0.03,true);tone("sine",3100,3000,t+0.09,0.5,0.025,true)},
 "status.html":function(t){nz(t,0.03,3000,2000,"bandpass",0.08,6);nz(t+0.12,0.03,3600,2400,"bandpass",0.08,6)},
 "vulns.html":function(t){tone("sine",300,300,t,0.18,0.07,true)},
 "ransomware.html":function(t){tone("sine",210,190,t,0.3,0.08,true)}
};
function tick(){if(!ok())return;var n=Date.now();if(n-lastTick<70)return;lastTick=n;tone("sine",2600,2200,ctx.currentTime,0.04,0.06,false)}
function click(){if(!ok())return;var t=ctx.currentTime;tone("sine",880,880,t,0.09,0.13,true);tone("sine",1320,1320,t+0.06,0.16,0.13,true)}
function whoosh(){if(!ok())return;var t=ctx.currentTime;tone("sawtooth",180,1400,t,0.3,0.07,true,[300,4500]);tone("sine",660,990,t+0.1,0.18,0.08,true)}
function chime(){
 if(played||!on())return;if(!ensure())return;
 var go=function(){if(ctx.state!=="running"||played)return;played=true;pageIn()};
 if(ctx.state==="running"){go();return}
 var p=ctx.resume&&ctx.resume();if(p&&p.then)p.then(go,function(){})}
function btn(){
 var b=document.createElement("button");b.type="button";b.id="argos-snd";
 b.style.cssText="position:fixed;left:10px;bottom:10px;z-index:2147482000;font:500 11.5px/1 system-ui,-apple-system,Segoe UI,sans-serif;padding:7px 11px;min-height:30px;border-radius:99px;border:1px solid rgba(128,128,128,.4);background:rgba(20,20,24,.72);color:#f5f5f7;cursor:pointer;backdrop-filter:blur(6px);opacity:.75";
 var paint=function(){b.textContent="Sound: "+(on()?"on":"off");b.setAttribute("aria-pressed",on()?"true":"false");b.setAttribute("aria-label","Interface sounds "+(on()?"on, click to turn off":"off, click to turn on"))};
 b.onclick=function(){try{localStorage.setItem(KEY,on()?"off":"on")}catch(e){}paint();if(on()){played=false;chime()}};
 paint();var f=document.querySelector("footer");if(f){b.style.position="static";b.style.margin="10px 0 0";b.style.opacity="1";f.appendChild(b)}else{var n=document.querySelector("#anav .an-qs");if(n&&n.parentNode){b.textContent=on()?"\u266A on":"\u266A off";b.style.cssText="font:500 12px/1 system-ui,-apple-system,Segoe UI,sans-serif;padding:0 10px;min-height:32px;border-radius:99px;border:1px solid rgba(128,128,128,.35);background:transparent;color:inherit;cursor:pointer;margin-left:6px;flex:none";var p0=paint;paint=function(){p0();b.textContent=on()?"\u266A on":"\u266A off"};b.onclick=function(){try{localStorage.setItem(KEY,on()?"off":"on")}catch(e){}paint();if(on()){played=false;chime()}};n.parentNode.insertBefore(b,n.nextSibling)}else(document.body||document.documentElement).appendChild(b)}}
var SEL="a[href],button,[role=button],summary,select,.chip,.card a";
function ui(){
 document.addEventListener("click",function(e){var t=e.target&&e.target.closest&&e.target.closest(SEL);if(!t||t.id==="argos-snd")return;
  var a=t.closest("a[href]"),same=a&&a.getAttribute("href")&&!/^(https?:|mailto:|#)/.test(a.getAttribute("href"));if(same)whoosh();else click()},true)}
function arm(){var h=function(){chime();if(played||ctx&&ctx.state==="running"){["pointerdown","keydown","touchstart"].forEach(function(e){removeEventListener(e,h,true)})}};
 ["pointerdown","keydown","touchstart"].forEach(function(e){addEventListener(e,h,true)})}
function start(){btn();ui();chime();if(!played)arm();window.argosSnd2={alert:function(){if(ok()){var t=ctx.currentTime;tone("sine",880,880,t,0.12,0.1,true);tone("sine",660,660,t+0.16,0.2,0.1,true)}}}}
if(document.readyState==="loading")document.addEventListener("DOMContentLoaded",start);else start();
})();
