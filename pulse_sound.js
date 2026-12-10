/* Argos Sentinel: short synthesized "power up" sound for the Pulse (home) page. Made in the browser with the Web Audio API:
   no sound file, no download, no network. Plays once per visit to the site tab. Browsers block sound until you click or press a
   key, so if it is blocked it plays on your first click or key press. A small button (bottom left) turns it on or off and
   remembers the choice. Quiet by design. */
(function(){
if(window.__argosSnd)return;window.__argosSnd=1;
var KEY="argos_sound",on=function(){try{return localStorage.getItem(KEY)!=="off"}catch(e){return true}};
var played=false;try{played=sessionStorage.getItem("argos_snd_played")==="1"}catch(e){}
var ctx=null;
function chime(){
 if(played||!on())return;
 var AC=window.AudioContext||window.webkitAudioContext;if(!AC)return;
 try{ctx=ctx||new AC()}catch(e){return}
 if(ctx.state==="suspended"){ctx.resume&&ctx.resume()}
 if(ctx.state!=="running")return;           // still blocked: wait for a click or key
 played=true;try{sessionStorage.setItem("argos_snd_played","1")}catch(e){}
 var t=ctx.currentTime+0.02,m=ctx.createGain();m.gain.value=0.16;m.connect(ctx.destination);
 // rising sweep
 var o=ctx.createOscillator(),g=ctx.createGain();o.type="sawtooth";o.frequency.setValueAtTime(110,t);o.frequency.exponentialRampToValueAtTime(880,t+0.7);
 var f=ctx.createBiquadFilter();f.type="lowpass";f.frequency.setValueAtTime(300,t);f.frequency.exponentialRampToValueAtTime(5000,t+0.7);
 g.gain.setValueAtTime(0.0001,t);g.gain.exponentialRampToValueAtTime(0.5,t+0.35);g.gain.exponentialRampToValueAtTime(0.0001,t+0.85);
 o.connect(f);f.connect(g);g.connect(m);o.start(t);o.stop(t+0.9);
 // confirming two-note chime (A5 then E6)
 [[880,0.62],[1318.5,0.8]].forEach(function(n){var x=ctx.createOscillator(),y=ctx.createGain();x.type="sine";x.frequency.value=n[0];
  y.gain.setValueAtTime(0.0001,t+n[1]);y.gain.exponentialRampToValueAtTime(0.55,t+n[1]+0.02);y.gain.exponentialRampToValueAtTime(0.0001,t+n[1]+0.7);
  x.connect(y);y.connect(m);x.start(t+n[1]);x.stop(t+n[1]+0.75)});
}
function btn(){
 var b=document.createElement("button");b.type="button";b.id="argos-snd";
 b.style.cssText="position:fixed;left:12px;bottom:12px;z-index:2147482000;font:500 12px/1 system-ui,-apple-system,Segoe UI,sans-serif;padding:8px 12px;min-height:32px;border-radius:99px;border:1px solid rgba(128,128,128,.4);background:rgba(20,20,24,.72);color:#f5f5f7;cursor:pointer;backdrop-filter:blur(6px)";
 var paint=function(){b.textContent="Sound: "+(on()?"on":"off");b.setAttribute("aria-pressed",on()?"true":"false");b.setAttribute("aria-label","Startup sound "+(on()?"on, click to turn off":"off, click to turn on"))};
 b.onclick=function(){try{localStorage.setItem(KEY,on()?"off":"on")}catch(e){}paint();if(on()){played=false;try{sessionStorage.removeItem("argos_snd_played")}catch(e){}chime()}};
 paint();document.body.appendChild(b);
}
function arm(){var h=function(){chime();if(played){["pointerdown","keydown","touchstart"].forEach(function(e){removeEventListener(e,h,true)})}};
 ["pointerdown","keydown","touchstart"].forEach(function(e){addEventListener(e,h,true)})}
function start(){btn();chime();if(!played)arm()}
if(document.readyState==="loading")document.addEventListener("DOMContentLoaded",start);else start();
})();
