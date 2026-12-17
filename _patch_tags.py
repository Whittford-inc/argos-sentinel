p='stories.html';s=open(p,encoding='utf-8').read()
def rep(a,b):
    global s
    assert s.count(a)==1,a[:70]
    s=s.replace(a,b)
css='.tg{display:inline-block;font:600 11px var(--font);padding:3px 10px;border-radius:999px;background:var(--fill);color:var(--tint,#0A84FF);margin:8px 6px 0 0;cursor:pointer;border:0}.tg.cat{background:var(--tint,#0A84FF);color:#fff}.tg:hover{filter:brightness(1.15)}.tg.on{outline:2px solid var(--tint,#0A84FF)}.stg{margin:6px 0 10px}.stg .tg{margin-top:6px;font-size:12px;padding:5px 12px}.stg b{font:600 12px var(--font)}'
rep('<style>.sv{','<style>'+css+'.sv{')
js=r'''
/* tags: one overall topic plus up to 4 keywords per story, derived from the story itself so new stories are tagged automatically */
const CATS=["Ransomware","Data breach","Vulnerabilities","AI","Malware and actors","Geopolitics","Critical infrastructure","Policy and regulation","Tech","Cyber security"],
GENERIC=/^(vulnerabilit|data breach|ransomware|cyber attack|malware|supply chain|software supply chain|geopolitics|regulation|enterprise software|web (servers|applications)|operating systems|identity|edge|network|email|physical threat|trade|spyware|state-linked|collaboration|virtuali|critical infra|industrial|conflict|phishing|public sector$)/i,
TECHK=[[/zero[- ]day/i,"Zero-day"],[/remote code execution|\bRCE\b/i,"Remote code execution"],[/SQL injection/i,"SQL injection"],[/phishing/i,"Phishing"],[/supply[- ]chain/i,"Supply chain"],[/authentication bypass|auth(entication)? bypass|without (a )?login|unauthenticated|no login/i,"Auth bypass"],[/credential|password hash/i,"Credential theft"],[/denial[- ]of[- ]service|\bDDoS\b/i,"DoS"],[/extort|data[- ]theft|leak site/i,"Extortion"],[/\bKEV\b|actively exploited|in the wild|exploited/i,"Exploited"],[/spyware/i,"Spyware"],[/botnet/i,"Botnet"],[/privilege escalation|privileged access/i,"Privilege escalation"],[/\bAI\b|LLM|agentic|artificial intelligence|prompt injection/i,"AI"]],
SECT=[[/healthcare|hospital|patient|medical|health/i,"Healthcare"],[/bank|financ|insur|securities|annuity|payment/i,"Finance"],[/government|federal|agency|ministry|department|public sector|municipal|council/i,"Government"],[/energy|power grid|grid|utility|oil|pipeline/i,"Energy"],[/telecom|mobile network|carrier/i,"Telecom"],[/airline|aviation|airport|shipping|port\b|transport/i,"Transport"],[/school|universit|education/i,"Education"],[/retail|e-?commerce|shop/i,"Retail"]],
CTRY=[[/\bRussia/i,"Russia"],[/\bChin(a|ese)\b/i,"China"],[/\bIran/i,"Iran"],[/North Korea|DPRK|Lazarus/i,"North Korea"],[/\bUkrain/i,"Ukraine"],[/\bIsrael/i,"Israel"],[/\bIndia\b/i,"India"],[/\bTaiwan/i,"Taiwan"],[/\bVietnam/i,"Vietnam"]];
const TC=new Map();
function tagsOf(t){let r=TC.get(t);if(r)return r;const ti=strip(t.title),top=strip(t.topic),tx=[ti,top,...(t.takeaways||[]).slice(0,3)].map(strip).join(" "),cve=(ti.match(/CVE-\d{4}-\d{4,}/)||[])[0]||((t.takeaways||[]).map(strip).join(" ").match(/CVE-\d{4}-\d{4,}/)||[])[0];
let cat;if(/ransomware|extortion group|leak site/i.test(ti+" "+top))cat="Ransomware";else if(/breach|data leak|data theft|stolen|exposed (customer|data)|intruder accessed|personal (data|information)/i.test(ti+" "+top))cat="Data breach";else if(cve||/vulnerab|\bflaw|zero-day|patch/i.test(ti+" "+top))cat="Vulnerabilities";else if(/\bAI\b|LLM|agentic|artificial intelligence|machine learning/i.test(ti+" "+top))cat="AI";else if(/malware|spyware|botnet|espionage|state-linked|trojan|backdoor|apt\d|threat actor|stealer/i.test(ti+" "+top))cat="Malware and actors";else if(/geopolit|conflict|trade|war\b|physical|sanction|military|election/i.test(ti+" "+top))cat="Geopolitics";else if(/infrastructure|industrial|\bICS\b|\bOT\b|grid|utilit/i.test(top+" "+ti))cat="Critical infrastructure";else if(/regulat|public sector|inspector general|\bSEC\b|law|policy|compliance/i.test(ti+" "+top))cat="Policy and regulation";else if(/software|server|operating system|virtual|collaboration|email|cloud|identity|edge|network|supply/i.test(top))cat="Tech";else cat="Cyber security";
const kw=[],add=x=>{x=String(x||"").trim();if(x&&x.toLowerCase()!==cat.toLowerCase()&&!kw.some(k=>k.toLowerCase()===x.toLowerCase())&&kw.length<4)kw.push(x)};
const pre=ti.split(/:\s|\s\(/)[0];if(pre&&pre!==ti&&pre.length<=34)add(pre);if(cve)add(cve);(t.families||[]).slice(0,2).forEach(add);
if(!GENERIC.test(top)&&top.length<=28)add(top);
CTRY.some(([re,n])=>re.test(tx)&&(add(n),true));TECHK.forEach(([re,n])=>{if(re.test(tx)&&n!==cat)add(n)});SECT.some(([re,n])=>re.test(top+" "+ti)&&(add(n),true));
r={cat,kw};TC.set(t,r);return r}
let QT="";const tagHit=t=>{if(!QT)return true;const g=tagsOf(t);return g.cat===QT||g.kw.some(k=>k.toLowerCase()===QT.toLowerCase())};
function tagChips(t){const g=tagsOf(t);return'<div class="tgs"><span class="tg cat" role="button" tabindex="0" data-tg="'+esc(g.cat)+'">'+esc(g.cat)+'</span>'+g.kw.map(k=>'<span class="tg" role="button" tabindex="0" data-tg="'+esc(k)+'">'+esc(k)+'</span>').join("")+'</div>'}
function tagBar(){const el=document.getElementById("stg");if(!el)return;const c={};S.stories.forEach(t=>{const g=tagsOf(t);c[g.cat]=(c[g.cat]||0)+1});el.innerHTML='<b>Topics:</b> '+CATS.filter(k=>c[k]).map(k=>'<span class="tg cat'+(QT===k?" on":"")+'" role="button" tabindex="0" data-tg="'+esc(k)+'">'+esc(k)+' '+c[k]+'</span>').join("")+(QT&&!c[QT]?'<br><b>Tag:</b> <span class="tg on" role="button" tabindex="0" data-tg="'+esc(QT)+'">'+esc(QT)+'</span>':"")+(QT?' <span class="tg" role="button" tabindex="0" data-tg="" title="Show every story">&#10005; Clear tag filter</span>':"")}
function setTag(v){QT=(QT===v?"":v);paint();tagBar();const sl=document.getElementById("stg");if(sl)sl.scrollIntoView({block:"nearest"})}
document.addEventListener("click",e=>{const g=e.target.closest&&e.target.closest("[data-tg]");if(!g)return;e.preventDefault();e.stopPropagation();setTag(g.getAttribute("data-tg"))},true);
document.addEventListener("keydown",e=>{if(e.key!=="Enter"&&e.key!==" ")return;const g=e.target.closest&&e.target.closest("[data-tg]");if(!g)return;e.preventDefault();setTag(g.getAttribute("data-tg"))});
'''
# insert before function card
rep('function card(t){',js+'function card(t){')
# card: add chips after blurb, outside anchor? keep inside as spans handled by capture click
rep('<p class="bl">${esc(blurb(t))}</p></a>`}','<p class="bl">${esc(blurb(t))}</p>${tagChips(t)}</a>`}')
rep('(!QV||t.severity===QV)&&q.every','(!QV||t.severity===QV)&&tagHit(t)&&q.every')
rep('K=QS+"|"+QK+"|"+QV;','K=QS+"|"+QK+"|"+QV+"|"+QT;')
rep('<div id="sl"></div>\';','<div id="stg" class="stg"></div><div id="sl"></div>\';')
rep('paint();sig()}','paint();tagBar();sig()}')
open(p,'w',encoding='utf-8').write(s)
