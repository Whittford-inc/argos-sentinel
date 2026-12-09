import re,sys
TOP=[("index.html","Home"),("globe.html","Map"),("news.html","News")]
SUB=[("news.html","All news"),("stories.html","Threat stories"),("vulns.html","Cyber"),("conflicts.html","Conflicts"),("legal.html","Legal"),("trade.html","Trade"),("actors.html","Threat actors"),("cameras.html","Cameras"),("shipping.html","Shipping"),("grid.html","Grid explorer"),("traffic-cams.html","Live cams"),("country-news.html","By country"),("country-risk.html","Country risk"),("coverage.html","Coverage"),("news.html#data","Data")]
def top(cur):return "<nav>"+"".join(f'<a href="{h}"'+(' aria-current="page"' if h==cur else "")+f">{t}</a>" for h,t in TOP)+"</nav>"
def sub(cur):return '<div class="subnav" aria-label="News sections"><div>'+"".join(f'<a href="{h}"'+(' aria-current="page"' if h==cur else "")+f">{t}</a>" for h,t in SUB)+"</div></div>"
PAGES={"index.html":("index.html",0),"landing_tpl.html":("index.html",0),"news.html":("news.html",1),"news_tpl.html":("news.html",1),"vulns.html":("news.html",1,"vulns.html"),"conflicts.html":("news.html",1,"conflicts.html"),"legal.html":("news.html",1,"legal.html"),"trade.html":("news.html",1,"trade.html"),"actors.html":("news.html",1,"actors.html"),"cameras.html":("news.html",1,"cameras.html"),"traffic-cams.html":("news.html",1,"traffic-cams.html"),"shipping.html":("news.html",1,"shipping.html"),"grid.html":("news.html",1,"grid.html"),"stories.html":("news.html",1,"stories.html"),"coverage.html":("news.html",1,"coverage.html"),"country-risk.html":("news.html",1,"country-risk.html")}
for f,v in PAGES.items():
    try:s=open(f,encoding="utf-8").read()
    except FileNotFoundError:continue
    s=re.sub(r"<nav>.*?</nav>",lambda m:top(v[0]),s,count=1,flags=re.S)
    s=re.sub(r'<div class="subnav".*?</div></div>',"",s,flags=re.S).replace("<!--SUBNAV-->","")
    if v[1]:
        cur=v[2] if len(v)>2 else ("news.html#data" if False else "news.html")
        s=s.replace("</header>","</header>"+sub(cur),1)
    open(f,"w",encoding="utf-8").write(s)
print("nav ok")
