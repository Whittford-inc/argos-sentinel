"""Applies the shared main menu to every static page.
The menu itself (groups, dropdowns, quick jump) lives in argos_nav.js, one list for all pages.
This script only (1) puts a small fallback link row where the old navigation was, (2) removes the old
second navigation bar, and (3) loads argos_nav.js right after the header. Safe to run repeatedly."""
import re
FALLBACK=[("index.html","Home"),("globe.html","Map"),("news.html","News"),("alerts.html","Alerts"),("status.html","Status")]
PAGES=["index.html","landing_tpl.html","news.html","news_tpl.html","stories.html","vulns.html","conflicts.html","alerts.html","legal.html","markets.html","relations.html","cities.html","whatsnew.html","status.html","about.html","report.html","labeled.html","actors.html","cameras.html","traffic-cams.html","shipping.html","grid.html","coverage.html","datasets.html","feeds.html","lookup.html","ransomware.html","hotsheet.html","country-risk.html","brief.html","brief_tpl.html"]
SCRIPT='<script src="argos_nav.js"></script>'
def holder(cur):
    return '<div class="anav" id="anav">'+"".join(f'<a class="t" href="{h}"'+(' aria-current="page"' if h==cur else "")+f">{t}</a>" for h,t in FALLBACK)+"</div>"
for f in PAGES:
    try:s=open(f,encoding="utf-8").read()
    except FileNotFoundError:continue
    s=s.replace(SCRIPT,"")
    s=re.sub(r'<div class="subnav".*?</div></div>',"",s,flags=re.S).replace("<!--SUBNAV-->","")
    h=holder(f)
    s2=re.sub(r'<div class="anav" id="anav"[^>]*>.*?</div>',lambda m:h,s,count=1,flags=re.S)
    if s2==s:s2=re.sub(r"<nav>.*?</nav>",lambda m:h,s,count=1,flags=re.S)
    s=s2.replace("</header>","</header>"+SCRIPT,1)
    open(f,"w",encoding="utf-8").write(s)
print("nav ok")
