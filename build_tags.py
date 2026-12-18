#!/usr/bin/env python3
"""Build data/tags.json: one set of typed tags for every item the site holds.
Tags are rule-based and read from the item's own text. Names are made canonical with the
MITRE ATT&CK aliases in data/definitions.json (Fancy Bear, Sofacy and APT28 become one tag).
Each tag keeps the reason it was given. Stdlib only, no network."""
import json,re,os,sys,time,hashlib,datetime
D=os.path.dirname(os.path.abspath(__file__));P=lambda *a:os.path.join(D,*a)
def load(n,default=None):
    try:
        with open(P(n),encoding='utf-8') as f:return json.load(f)
    except Exception:return default
def strip(s):return re.sub(r'<[^>]+>',' ',str(s or ''))
CATS=["Ransomware","Data breach","Vulnerabilities","AI","Malware and actors","Cybercrime and arrests","Fraud and scams","Privacy and surveillance","Geopolitics","Critical infrastructure","Policy and regulation","Cloud and identity","Software and platforms","Cyber security"]
CATRULES=[
("Ransomware",r"ransomware|extortion group|leak site|double extortion"),
("Data breach",r"breach|data on .{0,60}(taken|stolen|exposed)|(taken|stolen|exposed)\b.{0,40}(customer|member|records|data)|data leak|data theft|stolen|exposed (customer|data)|intruder accessed|personal (data|information)"),
("Vulnerabilities",r"CVE-\d{4}-\d{4,}|vulnerab|\bflaw|zero-day|patch|remote code execution|\bRCE\b"),
("AI",r"\bAI\b|LLM|agentic|artificial intelligence|machine learning"),
("Malware and actors",r"malware|spyware|botnet|espionage|state-linked|trojan|backdoor|\bapt ?\d|threat actor|stealer|loader|rootkit"),
("Cybercrime and arrests",r"arrest|charged|sentenced|extradit|indict|pleaded|law enforcement|seiz(ed|ure)|takedown|police"),
("Fraud and scams",r"scam|fraud|impersonat|fake (app|site|website)|phishing|smishing|vishing|business email compromise"),
("Privacy and surveillance",r"privacy|surveillance|tracking|facial recognition|gdpr|data protection"),
("Geopolitics",r"geopolit|conflict|trade|\bwar\b|sanction|military|election|missile|drone"),
("Critical infrastructure",r"infrastructure|industrial|\bICS\b|\bSCADA\b|\bOT\b|power grid|\bgrid\b|utilit|pipeline|water system"),
("Policy and regulation",r"regulat|public sector|inspector general|\bSEC\b|\blaw\b|policy|compliance|legislation|executive order|directive"),
("Cloud and identity",r"cloud|identity|\bSSO\b|\bMFA\b|okta|entra|azure|aws|oauth|authentication"),
("Software and platforms",r"software|server|operating system|virtual|collaboration|email gateway|browser|firmware|router|firewall|vpn|supply chain"),
]
CATRULES=[(c,re.compile(r,re.I)) for c,r in CATRULES]
TECHK=[(r"zero[- ]day","Zero-day"),(r"remote code execution|\bRCE\b","Remote code execution"),(r"SQL injection","SQL injection"),(r"phishing","Phishing"),(r"supply[- ]chain","Supply chain"),(r"authentication bypass|auth(entication)? bypass","Auth bypass"),(r"unauthenticated|without (a )?login|no login|pre-?auth","Pre-auth"),(r"credential|password hash","Credential theft"),(r"denial[- ]of[- ]service|\bDDoS\b","DoS"),(r"extort|data[- ]theft|leak site","Extortion"),(r"\bKEV\b|actively exploited|in the wild|exploited","Exploited"),(r"spyware","Spyware"),(r"botnet","Botnet"),(r"privilege escalation|privileged access","Privilege escalation"),(r"\bAI\b|LLM|agentic|artificial intelligence|prompt injection","AI use")]
SECT=[(r"healthcare|hospital|patient|medical|health","Healthcare"),(r"bank|financ|insur|securities|annuity|payment","Financial services"),(r"government|federal|agency|ministry|department|public sector|municipal|council","Government"),(r"energy|power grid|\bgrid\b|utility|oil|pipeline","Energy"),(r"telecom|mobile network|carrier","Telecom"),(r"airline|aviation|airport|maritime|shipping|railway","Transport"),(r"school|universit|education","Education"),(r"retail|e-?commerce|shop","Retail")]
CTRY=[(r"\bRussia","Russia"),(r"\bChin(a|ese)\b","China"),(r"\bIran","Iran"),(r"North Korea|DPRK|Lazarus","North Korea"),(r"\bUkrain","Ukraine"),(r"\bIsrael","Israel"),(r"\bIndia\b","India"),(r"\bTaiwan","Taiwan"),(r"\bVietnam","Vietnam"),(r"\bFrance\b|\bFrench\b","France"),(r"\bAustralia","Australia"),(r"\bUK\b|United Kingdom|\bBritain|\bBritish","UK"),(r"\bGerman(y)?\b","Germany"),(r"\bJapan","Japan"),(r"South Korea|\bKorean?\b","South Korea"),(r"\bCanad(a|ian)","Canada"),(r"\bBrazil","Brazil"),(r"\bNetherlands|\bDutch","Netherlands"),(r"\bUnited States|\bU\.S\.|\bUS\b","United States")]
def comp(l,flags=re.I):return [(re.compile(a,flags if n!="United States" and n not in("UK","France","Germany") else 0),n) for a,n in l]
TECHK=comp(TECHK);SECT=comp(SECT);CTRY=comp(CTRY,re.I)
GEN=set("software tools group threat windows linux network system research security average control remote access cloak hunters lynx mind play safe pass boot lock ace net cmd tor port data file time sample agent shell proxy bot trojan worm spyware ransom china cobalt strike ping chromium wiper chaos inception havoc ghost spider panda bear kitten typhoon blizzard sandstorm sleet bitter blue stealth cloud dragon tiger fox falcon eagle lion wolf snake mustang silver gold bronze copper nickel iron zinc carbon platinum".split())
def dslug(x):return re.sub(r'[^a-z0-9]+','-',str(x or '').lower()).strip('-')
class Names:
    """ATT&CK actor/malware names and aliases, matched in text and mapped to one canonical label."""
    def __init__(s):
        d=load('data/definitions.json',{}) or {};E=d.get('entries',{});A=d.get('alias',{});s.canon={};s.ctype={}
        for k,i in A.items():
            if not k.startswith('a:'):continue
            e=E.get(i)
            if not e or e.get('type') not in('actor','malware'):continue
            nm=k[2:].replace('-',' ')
            if len(nm)<4 or nm in GEN or dslug(nm) in GEN:continue
            s.canon[nm]=e['label'];s.ctype[nm]=e['type']
        names=sorted(s.canon,key=len,reverse=True)
        s.rx=re.compile(r'(?<![A-Za-z0-9])('+'|'.join(re.escape(n).replace(r'\ ','[ -]') for n in names)+r')(?![A-Za-z0-9])',re.I) if names else None
    def find(s,text):
        out={}
        if not s.rx:return out
        for m in s.rx.finditer(text):
            raw=m.group(1);nm=re.sub(r'[ -]+',' ',raw.lower())
            if nm not in s.canon:continue
            # a name that is also an ordinary word must be capitalised or contain a digit in the text
            if not (raw[0].isupper() or re.search(r'\d',raw)) and len(nm)<7:continue
            out.setdefault((s.ctype[nm],s.canon[nm]),raw)
        return out
KEV={}
def kevload():
    k=load('kev.json',{}) or {}
    for v in k.get('vulnerabilities',[]):KEV[v.get('cveID','').upper()]=(v.get('vendorProject',''),v.get('product',''))
GENERIC=re.compile(r'^(vulnerabilit|data breach|ransomware|cyber attack|malware|supply chain|software supply chain|geopolitics|regulation|enterprise software|web (servers|applications)|operating systems|identity|edge|network|email|physical threat|trade|spyware|state-linked|collaboration|virtuali|critical infra|industrial|conflict|phishing|public sector$|cyber|legal|labeled|tech|world|actor)',re.I)
CVE=re.compile(r'CVE-\d{4}-\d{4,}',re.I)
def tag_item(text,title,top,NM,extra=None,fam=None,attack=None):
    """Return {c, c2, t:[[type,name,why]], q}. text = title+summary; title is weighted for category."""
    ti=strip(title);tx=strip(text);tt=ti+" "+strip(top)
    cats=[c for c,rx in CATRULES if rx.search(tt)]
    if not cats:cats=[c for c,rx in CATRULES[:12] if rx.search(tx)][:2]
    strong=bool(cats);primary=cats[0] if cats else "Cyber security";sec=[c for c in cats[1:3]]
    tags=[];seen=set()
    def add(t,n,why):
        n=str(n or '').strip()
        if not n or (t,n.lower()) in seen or n.lower()==primary.lower():return
        seen.add((t,n.lower()));tags.append([t,n,why])
    for (t,c),raw in NM.find(ti+" "+strip(top)+" "+" ".join(fam or [])+" "+tx[:1200]).items():add('actor' if t=='actor' else 'malware',c,'name or alias "'+raw+'" in the text (ATT&CK)')
    for a in (attack or []):add('actor',a,'ATT&CK group page')
    for f in (fam or []):
        c=NM.canon.get(re.sub(r'[ -]+',' ',str(f).lower()))
        add('malware',c or f,'listed malware family')
    cves=[]
    for m in CVE.finditer(ti+" "+tx):
        c=m.group(0).upper()
        if c not in cves:cves.append(c)
    for c in cves[:3]:
        add('cve',c,'CVE in the text')
        v=KEV.get(c)
        if v and v[0] and v[0].lower() not in('n/a','multiple'):add('org',v[0],'vendor of '+c+' (CISA KEV)')
    for rx,n in CTRY:
        if rx.search(tx):add('country',n,'country named in the text')
        if sum(1 for t in tags if t[0]=='country')>=2:break
    for rx,n in SECT:
        if rx.search(tt):add('sector',n,'sector words in the title or topic');break
    for rx,n in TECHK:
        if rx.search(tx):add('tech',n,'technique or theme in the text')
        if sum(1 for t in tags if t[0]=='tech')>=3:break
    if len(tags)<2:
        pre=re.split(r':\s|\s\(',ti)[0].strip()
        if pre and pre!=ti and len(pre)<=34:add('subject',pre,'subject named before the colon in the title')
        elif pre==ti:
            m=re.match(r"^((?:[A-Z][\w&.'-]*)(?:\s+(?:[A-Z][\w&.'-]*|of|and|the)){0,3})\b",ti)
            if m and 3<=len(m.group(1))<=34 and not re.match(r'^(The|A|An|New|Why|How|What)$',m.group(1)):add('subject',re.sub(r'\s+(of|and|the)$','',m.group(1)),'leading name in the title')
        tp=strip(top)
        if len(tags)<2 and tp and len(tp)<=28 and not GENERIC.match(tp):add('subject',tp,'topic label')
    order={'actor':0,'malware':1,'cve':2,'org':3,'country':4,'sector':5,'tech':6,'subject':7}
    tags.sort(key=lambda t:order.get(t[0],9));tags=tags[:7]
    sig=sum(1 for t in tags if t[0] in('actor','malware','cve','org'))*2+sum(1 for t in tags if t[0] in('country','sector','tech'))
    q=round(min(1.0,(0.35 if strong else 0.1)+0.12*sig),2)
    return {'c':primary,'c2':sec,'t':tags,'q':q}
def main():
    t0=time.time();kevload();NM=Names();out={};cnt={}
    def put(k,r,d=''):
        if d and re.match(r'^\d{4}-\d\d-\d\d',str(d)):r['d']=str(d)[:10]
        out[k]=r;kind=k.split(':',1)[0];cnt[kind]=cnt.get(kind,0)+1
    # stories
    S=(load('stories.json',{}) or {}).get('stories',[])
    for s in S:
        tk=[strip(x) for x in (s.get('takeaways') or [])[:4]]
        put('story:'+s['id'],tag_item(s.get('title','')+' '+' '.join(tk),s.get('title',''),s.get('topic',''),NM,fam=s.get('families')),s.get('updated') or s.get('started') or '')
    # news rows: [date,cat,region,?,title,summary,url,id,attack,score,level]
    N=load('news_data.json',{}) or {};att=N.get('attack',{})
    for r in N.get('rows',[]):
        try:
            cat=r[1];sc=r[9] if len(r)>9 and isinstance(r[9],(int,float)) else 0
            if cat in('Conflict','Labeled') and sc<60:continue
            ids=[x for x in (r[8] or []) if isinstance(x,str)]
            aa=[att.get(x,'').replace('Group: ','') for x in ids if x.startswith('G')][:2]
            tq=[att.get(x,'') for x in ids if x.startswith('T')][:2] if cat!='Actor' else []
            rec=tag_item(r[4]+' '+r[5],r[4],cat,NM,attack=[a for a in aa if a])
            for n in tq:
                if n and not any(t[1].lower()==n.lower() for t in rec['t']) and len(rec['t'])<7:rec['t'].append(['tech',n,'ATT&CK technique mapping'])
            put('news:'+r[7],rec,r[0])
        except Exception:pass
    # rss, alerts, legal
    for it in (load('cyber_rss.json',{}) or {}).get('items',[]):
        put('rss:'+it['u'],tag_item(it['t'],it['t'],'',NM),it.get('d',''))
    for a in (load('alerts.json',{}) or {}).get('alerts',[]):
        put('alert:'+a['id'],tag_item((a.get('title','')+' '+a.get('detail','')),a.get('title',''),a.get('kind',''),NM),str((load('alerts.json',{}) or {}).get('asof',''))[:10])
    L=load('legal_items.json',[]) or []
    for l in L:
        if l.get('u'):put('legal:'+l['u'],tag_item(l.get('h','')+' '+l.get('s',''),l.get('h',''),l.get('c',''),NM),l.get('d',''))
    meta={'built':datetime.datetime.utcnow().strftime('%Y-%m-%dT%H:%M:%S'),'counts':cnt,'cats':CATS,
          'types':{'actor':'Threat actor','malware':'Malware or tool','cve':'CVE','org':'Vendor','country':'Country','sector':'Sector','tech':'Technique or theme','subject':'Subject'},
          'note':'Rule-based tags read from each item\'s own text. Names are made canonical with MITRE ATT&CK aliases. q is how many independent signals support the tags (0 to 1), not a truth score.'}
    os.makedirs(P('data'),exist_ok=True)
    with open(P('data','tags.json'),'w',encoding='utf-8') as f:json.dump({'_meta':meta,'items':out},f,ensure_ascii=False,separators=(',',':'))
    print('tags:',cnt,'items',len(out),'bytes',os.path.getsize(P('data','tags.json')),'secs',round(time.time()-t0,1))
if __name__=='__main__':main()
