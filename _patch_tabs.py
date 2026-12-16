p='datalab.html';s=open(p,encoding='utf-8').read()
def rep(a,b,n=1):
    global s
    assert s.count(a)==n,(s.count(a),a[:60])
    s=s.replace(a,b)
import re
# tab bar replaces jump nav
m=re.search(r'<nav class="sx-jump".*?</nav>',s,re.S);assert m
s=s.replace(m.group(0),'<div class="sx-jump" id="dltabs" role="tablist" aria-label="Data Lab sections"><button type="button" role="tab" data-t="search">Search and link graph</button><button type="button" role="tab" data-t="over">What changed</button><button type="button" role="tab" data-t="chart">Chart series</button><button type="button" role="tab" data-t="data">All signals and method</button></div>')
rep('<h2 class="sec" id="s-search">','<div class="dltab" data-t="search"><h2 class="sec" id="s-search">')
rep('<div class="col" id="stats"','</div><div class="dltab" data-t="over"><div class="col" id="stats"')
rep('<h2 class="sec" id="s-explore">','</div><div class="dltab" data-t="chart"><h2 class="sec" id="s-explore">')
rep('<details class="sx-fold" id="s-all">','</div><div class="dltab" data-t="data"><details class="sx-fold" id="s-all">')
rep('<div class="card" id="meth"></div></details>\n</main>','<div class="card" id="meth"></div></details>\n</div></main>')
# css + js
rep('<style id="dlfull">','<style id="dlfull">.dltab{display:none}.dltab.on{display:block}#dltabs{position:sticky;top:0;z-index:40;padding:8px 0;background:var(--bg)}#dltabs button{font:600 14px var(--font);padding:8px 16px;min-height:36px;border:0;border-radius:99px;background:var(--fill,rgba(120,120,128,.16));color:inherit;cursor:pointer}#dltabs button.on{background:var(--tint,#0A84FF);color:#fff}#sub{display:none}')
js='''<script>(function(){var T=["search","over","chart","data"];window.dlTab=function(t,noScroll){if(T.indexOf(t)<0)t="search";document.querySelectorAll(".dltab").forEach(function(d){d.classList.toggle("on",d.dataset.t===t)});document.querySelectorAll("#dltabs button").forEach(function(b){b.classList.toggle("on",b.dataset.t===t);b.setAttribute("aria-selected",b.dataset.t===t)});try{sessionStorage.setItem("argos.dl.tab",t)}catch(e){}if(!noScroll)window.scrollTo(0,0)};document.querySelectorAll("#dltabs button").forEach(function(b){b.onclick=function(){dlTab(b.dataset.t)}});var t0="search";try{t0=sessionStorage.getItem("argos.dl.tab")||"search"}catch(e){}if(/[#&?]q=/.test(location.hash+location.search))t0="search";dlTab(t0,1)})();</script>'''
rep('<script src="datalab_search.js?v=lab1">',js+'<script src="datalab_search.js?v=lab1">')
# pick switches to chart tab
rep('function pick(id){if(!D.series[id])return;','function pick(id,quiet){if(!D.series[id])return;if(!quiet&&window.dlTab)dlTab("chart");')
rep('f.forEach(function(x){pick(x.id)})','f.forEach(function(x){pick(x.id,1)})')
# kpi click -> data tab
rep('$("tq").value="";$("td").value="";renderTab();$("tab").scrollIntoView','$("tq").value="";$("td").value="";renderTab();dlTab("data",1);var sa=$("s-all");if(sa)sa.open=true;$("tab").scrollIntoView')
open(p,'w',encoding='utf-8').write(s)
