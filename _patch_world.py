import re
b=open("build_hubs.py",encoding="utf-8").read()
i=b.index(' "countries": ('); j=b.index(' "cyber": (')
b=b[:i]+''' "world": ("World", "Country and region views: hot sheets, conflicts, risk index, relations and markets.",
   [("hotsheet","Hot sheets","hotsheet.html"),("conflicts","Conflicts","conflicts.html"),("risk","Country risk","country-risk.html"),("relations","Relations","relations.html"),("markets","Markets","markets.html")]),
'''+b[j:]
open("build_hubs.py","w",encoding="utf-8").write(b)
s=open("argos_nav.js",encoding="utf-8").read()
s=s.replace("countries.html#","world.html#")
a='"hotsheet": "world.html#v=hotsheet"'
assert s.count(a)==1
s=s.replace(a,'"conflicts": "world.html#v=conflicts", "markets": "world.html#v=markets", '+a)
m=re.search(r'\{ label: "World", items: \[.*?\] \},\n(?=\s*\{ label: "Research")',s,re.S); assert m
s=s.replace(m.group(0),'{ label: "World", href: "world.html#v=hotsheet", kw: "countries conflicts war strikes drones acled hot sheets country risk score forecast relations sentiment tone diplomacy markets stocks economy stress trade exports" },\n')
open("argos_nav.js","w",encoding="utf-8").write(s)
