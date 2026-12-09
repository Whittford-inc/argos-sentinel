#!/usr/bin/env python3
"""Builds relations_index.json: country names and match words for the Relations page. Ambiguous words (Jordan, Georgia, Turkey, Washington...) are
never matched in plain text; stories about those countries need the curated country tag or the local Llama tags. Offline, stdlib only."""
import json,os
from country_aliases import AL
H=os.path.dirname(os.path.abspath(__file__))
cc=json.load(open(os.path.join(H,"country_news_full.json"),encoding="utf-8"))["cc"]
AMB={"jordan","georgia","turkey","chad","guinea","washington","victoria","niger","mali","china"}-{"china"}
out={}
for iso,v in cc.items():
    n=v["n"];ws=[w for w in AL.get(iso,"").replace("white house","white_house").split() if w not in("us","uk")]
    FRAG={"abu","dhabi","tel","aviv","hong","kong","strait","taiwan","jinping","xi","pla","new","york","san","sri","lanka","saudi","arabia","north","south","korea","kingdom","united","states"}  # fragments of multi-word aliases that AL stores space-separated
    ws=[w.replace("white_house","white house") for w in ws if w not in AMB and w not in FRAG and (len(w)>3 or w in("uae","idf"))]
    out[iso]={"n":n,"al":([n] if n.lower() not in AMB else [])+ws,"amb":n.lower() in AMB}
t=os.path.join(H,"relations_index.json.tmp");json.dump(out,open(t,"w",encoding="utf-8"),ensure_ascii=False,separators=(",",":"));os.replace(t,os.path.join(H,"relations_index.json"))
print("relations_index.json",len(out),"countries")
