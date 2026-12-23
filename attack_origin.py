"""Argos Sentinel: which country a MITRE ATT&CK group is attributed to, read from MITRE's own group description.
Only a sentence that states the origin counts (attributed to / state-sponsored / based in / nexus ...); mentions of victims do not.
Groups whose description names no origin get none: unattributed is not the same as no country."""
import json,re
CT={"CN":["China","Chinese","PRC","People's Republic of China","People’s Republic of China","People's Liberation Army","People’s Liberation Army","PLA","Ministry of State Security","MSS"],
"RU":["Russia","Russian","GRU","SVR","FSB","General Staff Main Intelligence","Foreign Intelligence Service","Federal Security Service"],
"KP":["North Korea","North Korean","DPRK","Reconnaissance General Bureau","RGB"],
"IR":["Iran","Iranian","IRGC","Islamic Revolutionary Guard","MOIS","Ministry of Intelligence and Security"],
"IN":["India","Indian"],"PK":["Pakistan","Pakistani"],"VN":["Vietnam","Vietnamese"],"KR":["South Korea","South Korean"],
"BY":["Belarus","Belarusian"],"LB":["Lebanese","Lebanon"],"IL":["Israel","Israeli"],"TR":["Turkey","Turkish"],
"NG":["Nigeria","Nigerian"],"AE":["UAE","United Arab Emirates"],"BR":["Brazil","Brazilian"],"RO":["Romania","Romanian"],"GB":["British","UK-based"]}
BIG={"CN","RU","KP","IR"}
CTX=r"(?:state-sponsored|sponsored|nexus|based|operat\w*|attributed|affiliated|linked|associated|assessed|believed|suspected|actors?|threat group|cyber espionage|government|military|intelligence|ministry|bureau|army|front company|on behalf)"
def attrib(desc):
    t=re.sub(r"\(Citation:[^)]*\)","",desc);t=re.sub(r"\[([^\]]+)\]\([^)]*\)",r"\1",t)
    out={}
    for s in re.split(r"(?<=[.!?])\s+",t):
        if re.search(r"\b(target\w*|against|victim\w*|attack\w* on|impersonat\w*|spoof\w*)\b",s,re.I) and not re.search(r"(attributed|sponsored|nexus|operat\w+ (out of|on behalf)|based in|based)",s,re.I):continue
        for iso,ks in CT.items():
            for k in ks:
                for m in re.finditer(r"(?<![A-Za-z])"+re.escape(k)+r"(?![A-Za-z])",s):
                    pre=s[max(0,m.start()-45):m.start()];post=s[m.end():m.end()+60]
                    if re.search(r"(target\w*|against|in|within|including|across)\s+(?:\w+\s+){0,3}$",pre,re.I) and not re.search(r"(attributed|operat|based|sponsored)",pre,re.I):continue
                    if re.match(r"\s+(?:and \w+ )?(organi[sz]ations?|entit|compan|individ|target|victim|critical|firms?|users?|businesses|networks?)",post,re.I):continue
                    ctx=pre+" "+post
                    ok=re.search(CTX,ctx,re.I) if iso in BIG else re.search(r"(attributed to|sponsored|nexus|operat\w+ (?:out of|on behalf)|based in|-based|origin|affiliated with|located in|\w+ government)",ctx,re.I)
                    if ok:out.setdefault(iso,s.strip()[:220]);break
    return out
