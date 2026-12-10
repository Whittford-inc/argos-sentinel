#!/usr/bin/env python3
"""Argos Sentinel: refresh the Markets page data. Standard library only, free no-key sources only.

  markets.json  volatility, stress, credit, rates, FX, commodities, equity indices, crypto (FRED public CSV, St. Louis Fed)
  symbols.json  listed stocks and ETFs worldwide: US (Nasdaq Trader + SEC), India (NSE), China (SSE, SZSE), Russia (MOEX), Australia (ASX), plus any exchange list you drop into exchange_lists/

Each source is fetched on its own. A source that fails keeps the previous copy of its data and is reported; nothing is ever
invented or filled in. Exit code 1 only if nothing at all could be refreshed. SEC asks for a contact in the User-Agent:
set the ARGOS_CONTACT environment variable (an email or URL) if you want to identify yourself."""
import urllib.request,urllib.error,csv,io,json,os,sys,time,ssl,hashlib,urllib.parse,datetime as dt
D=os.path.dirname(os.path.abspath(__file__));os.chdir(D)
CONTACT=os.environ.get("ARGOS_CONTACT","personal dashboard")
UA={"User-Agent":"ArgosSentinel/1.0 ("+CONTACT+")","Accept":"*/*"}
def get(u,t=45):
    return urllib.request.urlopen(urllib.request.Request(u,headers=UA),timeout=t).read()
# id, name, group, unit, change kind (abs = difference in the unit, pct = percent change)
S=[
("VIXCLS","VIX · S&P 500 implied volatility","Volatility","index pts","abs"),
("VXVCLS","VIX3M · 3-month implied volatility","Volatility","index pts","abs"),
("VXNCLS","VXN · Nasdaq-100 volatility","Volatility","index pts","abs"),
("RVXCLS","RVX · Russell 2000 volatility","Volatility","index pts","abs"),
("OVXCLS","OVX · Crude oil volatility","Volatility","index pts","abs"),
("GVZCLS","GVZ · Gold volatility","Volatility","index pts","abs"),
("VXEEMCLS","VXEEM · Emerging markets volatility","Volatility","index pts","abs"),
("EVZCLS","EVZ · Euro currency volatility","Volatility","index pts","abs"),
("STLFSI4","St. Louis Fed Financial Stress Index (weekly)","Stress and credit","index","abs"),
("NFCI","Chicago Fed National Financial Conditions (weekly)","Stress and credit","index","abs"),
("BAMLH0A0HYM2","US high-yield option-adjusted spread","Stress and credit","pp","abs"),
("BAMLC0A0CM","US investment-grade option-adjusted spread","Stress and credit","pp","abs"),
("BAMLEMCBPIOAS","Emerging-market corporate spread","Stress and credit","pp","abs"),
("DGS3MO","US Treasury 3-month yield","Rates","%","abs"),
("DGS2","US Treasury 2-year yield","Rates","%","abs"),
("DGS5","US Treasury 5-year yield","Rates","%","abs"),
("DGS10","US Treasury 10-year yield","Rates","%","abs"),
("DGS30","US Treasury 30-year yield","Rates","%","abs"),
("T10Y2Y","10-year minus 2-year yield","Rates","pp","abs"),
("T10Y3M","10-year minus 3-month yield","Rates","pp","abs"),
("DFII10","10-year real yield (TIPS)","Rates","%","abs"),
("T10YIE","10-year breakeven inflation","Rates","%","abs"),
("SOFR","SOFR overnight rate","Rates","%","abs"),
("DTWEXBGS","Broad US dollar index","Currencies","index","pct"),
("DEXUSEU","US dollars per euro","Currencies","USD","pct"),
("DEXJPUS","Japanese yen per US dollar","Currencies","JPY","pct"),
("DEXCHUS","Chinese yuan per US dollar","Currencies","CNY","pct"),
("DEXUSUK","US dollars per pound","Currencies","USD","pct"),
("DCOILWTICO","WTI crude oil","Commodities","USD/bbl","pct"),
("DCOILBRENTEU","Brent crude oil","Commodities","USD/bbl","pct"),
("DHHNGSP","Henry Hub natural gas","Commodities","USD/MMBtu","pct"),
("SP500","S&P 500","Equity indices","index","pct"),
("NASDAQCOM","Nasdaq Composite","Equity indices","index","pct"),
("DJIA","Dow Jones Industrial Average","Equity indices","index","pct"),
("NIKKEI225","Nikkei 225","Equity indices","index","pct"),
("CBBTCUSD","Bitcoin (Coinbase)","Crypto","USD","pct"),
("CBETHUSD","Ether (Coinbase)","Crypto","USD","pct"),
]
KEEP=260
def fred(sid):
    start=(dt.date.today()-dt.timedelta(days=560)).isoformat()
    raw=get(f"https://fred.stlouisfed.org/graph/fredgraph.csv?id={sid}&cosd={start}").decode("utf-8","replace")
    rows=list(csv.reader(io.StringIO(raw)))
    if not rows or len(rows[0])<2 or rows[0][0].upper()!="OBSERVATION_DATE" and rows[0][0].upper()!="DATE":raise ValueError("unexpected FRED header: "+",".join(rows[0])[:60])
    out=[]
    for r in rows[1:]:
        if len(r)<2 or r[1] in (".",""):continue
        try:out.append((r[0],float(r[1])))
        except ValueError:continue
    if not out:raise ValueError("no observations")
    return out[-KEEP:]
def stats(obs,kind):
    d=[o[0] for o in obs];v=[o[1] for o in obs];last=v[-1]
    def ch(n):
        if len(v)<=n:return None
        b=v[-1-n]
        if kind=="pct":return None if b==0 else round((last/b-1)*100,2)
        return round(last-b,3)
    win=v[-252:];pr=round(100*sum(1 for x in win if x<=last)/len(win)) if win else None
    return {"d":d[-1],"v":last,"c1":ch(1),"c5":ch(5),"c21":ch(21),"pr":pr,"hd":d,"h":v}
def load(f):
    try:return json.load(open(f,encoding="utf-8"))
    except Exception:return None
def save(f,o):
    tmp=f+".tmp";json.dump(o,open(tmp,"w",encoding="utf-8"),separators=(",",":"),ensure_ascii=False);os.replace(tmp,f)
ok=0;report=[]
# 1. FRED series (kept per series: a failed series keeps its previous history)
old=load("markets.json") or {"series":{}}
cur={"asof":dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),"source":"FRED, Federal Reserve Bank of St. Louis (public CSV, no key). Cboe VIX family and ICE BofA indexes are republished there; values lag by about one business day.","series":dict(old.get("series",{}))}
fo=0;ff=[]
for sid,name,grp,unit,kind in S:
    try:
        obs=fred(sid);st=stats(obs,kind);st.update({"n":name,"g":grp,"u":unit,"k":kind});cur["series"][sid]=st;fo+=1
    except Exception as e:
        ff.append(sid);print(f"  {sid}: skipped ({type(e).__name__}: {str(e)[:80]})",flush=True)
        if sid in cur["series"]:cur["series"][sid]["stale"]=True
    time.sleep(.25)
    if fo==0 and len(ff)>=3:break   # network is blocked: stop early instead of waiting on every series
if fo:
    cur["failed"]=ff;save("markets.json",cur);ok+=1
print(f"FRED: {fo} of {len(S)} series refreshed"+(f"; failed: {', '.join(ff)}" if ff else ""),flush=True)
# 2. Listed securities, worldwide. Each source stands alone; a failed source keeps its previous rows.
import zipfile,re
import xml.etree.ElementTree as ET
def parse_pipe(txt):
    lines=[l for l in txt.splitlines() if l.strip()]
    hdr=lines[0].split("|");rows=[]
    for l in lines[1:]:
        if l.startswith("File Creation Time"):continue
        p=l.split("|")
        if len(p)>=len(hdr):rows.append(dict(zip(hdr,p)))
    return rows
EXCH={"A":"NYSE American","N":"NYSE","P":"NYSE Arca","Z":"Cboe BZX","V":"IEX"}
NASDAQ_MKT={"Q":"Nasdaq Global Select","G":"Nasdaq Global","S":"Nasdaq Capital"}
def src_us():
    nq=parse_pipe(get("https://www.nasdaqtrader.com/dynamic/SymDir/nasdaqlisted.txt",90).decode("utf-8","replace"))
    ot=parse_pipe(get("https://www.nasdaqtrader.com/dynamic/SymDir/otherlisted.txt",90).decode("utf-8","replace"))
    ciks={}
    try:
        sj=json.loads(get("https://www.sec.gov/files/company_tickers.json",60))
        for v in sj.values():ciks[str(v["ticker"]).upper()]=int(v["cik_str"])
    except Exception as e:print(f"  SEC tickers skipped ({type(e).__name__}); EDGAR links will be searches")
    cik=lambda s:ciks.get(s.upper().replace(".","-")) or ciks.get(s.upper()) or 0
    out=[]
    for r in nq:
        if r.get("Test Issue")=="Y" or "Symbol" not in r:continue
        s=r["Symbol"].strip();out.append([s,r["Security Name"].strip(),NASDAQ_MKT.get(r.get("Market Category","").strip(),"Nasdaq"),"US",1 if r.get("ETF")=="Y" else 0,cik(s),1 if r.get("Financial Status","N").strip() not in ("N","") else 0])
    for r in ot:
        if r.get("Test Issue")=="Y" or "ACT Symbol" not in r:continue
        s=r["ACT Symbol"].strip();out.append([s,r["Security Name"].strip(),EXCH.get(r.get("Exchange","").strip(),r.get("Exchange","")),"US",1 if r.get("ETF")=="Y" else 0,cik(s),0])
    if len(out)<3000:raise ValueError(f"only {len(out)} US symbols parsed")
    return out
def src_asx():
    t=get("https://www.asx.com.au/asx/research/ASXListedCompanies.csv",60).decode("utf-8-sig","replace")
    rd=list(csv.reader(io.StringIO(t)));out=[]
    for r in rd:
        if len(r)>=2 and re.fullmatch(r"[A-Z0-9]{2,5}",r[1].strip()) and r[1].strip()!="ASX code":out.append([r[1].strip()+".AX",r[0].strip().title() if r[0].isupper() else r[0].strip(),"ASX","AU",0,0,0])
    if len(out)<1000:raise ValueError(f"only {len(out)} ASX rows parsed")
    return out
def src_nse():
    t=get("https://archives.nseindia.com/content/equities/EQUITY_L.csv",60).decode("utf-8-sig","replace")
    rd=csv.DictReader(io.StringIO(t));out=[]
    for r in rd:
        r={(k or "").strip():(v or "").strip() for k,v in r.items()}
        if r.get("SYMBOL"):out.append([r["SYMBOL"]+".NS",r.get("NAME OF COMPANY",""),"NSE India","IN",0,0,0])
    if len(out)<1000:raise ValueError(f"only {len(out)} NSE rows parsed")
    return out
def read_xlsx(path):  # path or file-like object
    """Minimal .xlsx reader (first sheet, strings and numbers only), standard library only."""
    z=zipfile.ZipFile(path);M="{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
    ss=[]
    if "xl/sharedStrings.xml" in z.namelist():
        for si in ET.fromstring(z.read("xl/sharedStrings.xml")).iter(M+"si"):ss.append("".join(t.text or "" for t in si.iter(M+"t")))
    sh=sorted(n for n in z.namelist() if re.fullmatch(r"xl/worksheets/sheet\d+\.xml",n))[0]
    def cn(ref):
        k=0
        for ch in re.match(r"[A-Z]+",ref).group(0):k=k*26+ord(ch)-64
        return k-1
    rows=[]
    for row in ET.fromstring(z.read(sh)).iter(M+"row"):
        cells={}
        for c in row.iter(M+"c"):
            v=c.find(M+"v");t=c.get("t")
            if t=="inlineStr":val="".join(x.text or "" for x in c.iter(M+"t"))
            elif v is None or v.text is None:continue
            else:val=ss[int(v.text)] if t=="s" else v.text
            cells[cn(c.get("r"))]=val.strip()
        if cells:rows.append([cells.get(i,"") for i in range(max(cells)+1)])
    return rows
# Moscow Exchange serves a certificate issued by Russia's government CA, which operating systems do not trust.
# That root (certs/moex_root_ca.pem) is trusted ONLY for requests to iss.moex.com, only if its SHA-256 matches the
# value below, and is never added to the system store. Certificate and host name checks stay on. Delete the file to turn this off.
MOEX_HOST="iss.moex.com"
MOEX_CA=os.path.join("certs","moex_root_ca.pem")
MOEX_CA_SHA256="d26d2d0231b7c39f92cc738512ba54103519e4405d68b5bd703e9788ca8ecf31"
class _MoexOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        u=urllib.parse.urlsplit(newurl)
        if u.scheme!="https" or u.hostname!=MOEX_HOST:raise ValueError("MOEX redirected off "+MOEX_HOST)
        return super().redirect_request(req,fp,code,msg,headers,newurl)
def get_moex(u,t=60):
    x=urllib.parse.urlsplit(u)
    if x.scheme!="https" or x.hostname!=MOEX_HOST:raise ValueError("get_moex is only for https://"+MOEX_HOST)
    try:return get(u,t)
    except urllib.error.URLError as e:
        if not isinstance(e.reason,ssl.SSLCertVerificationError) or not os.path.exists(MOEX_CA):raise
    pem=open(MOEX_CA,encoding="ascii").read()
    if pem.count("BEGIN CERTIFICATE")!=1 or hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem.strip())).hexdigest()!=MOEX_CA_SHA256:
        raise ValueError(MOEX_CA+" does not match the pinned fingerprint; not used")
    op=urllib.request.build_opener(urllib.request.HTTPSHandler(context=ssl.create_default_context(cadata=pem)),_MoexOnly())
    return op.open(urllib.request.Request(u,headers=UA),timeout=t).read()
def src_moex():
    out=[]
    for board,etf in (("TQBR",0),("TQTF",1)):
        j=json.loads(get_moex(f"https://iss.moex.com/iss/engines/stock/markets/shares/boards/{board}/securities.json?iss.meta=off&iss.only=securities&securities.columns=SECID,SHORTNAME,SECNAME",60))
        cols=j["securities"]["columns"];i=cols.index("SECID");n=cols.index("SECNAME");sn=cols.index("SHORTNAME")
        for r in j["securities"]["data"]:
            if r[i]:out.append([str(r[i])+".ME",(r[n] or r[sn] or "").strip(),"Moscow Exchange","RU",etf,0,0])
    if len(out)<100:raise ValueError(f"only {len(out)} MOEX rows parsed")
    return out
def src_szse():
    raw=get("https://www.szse.cn/api/report/ShowReport?SHOWTYPE=xlsx&CATALOGID=1110&TABKEY=tab1&random=0.1",90)
    rows=read_xlsx(io.BytesIO(raw))
    if not rows:raise ValueError("empty SZSE sheet")
    hdr=[x.strip() for x in rows[0]]
    a=next(k for k,x in enumerate(hdr) if x in ("A股代码","A股代码 A Share Code") or "代码" in x);b=next(k for k,x in enumerate(hdr) if "简称" in x)
    out=[[r[a].strip().zfill(6)+".SZ",r[b].strip(),"Shenzhen SE","CN",0,0,0] for r in rows[1:] if len(r)>max(a,b) and r[a].strip()]
    if len(out)<1500:raise ValueError(f"only {len(out)} SZSE rows parsed")
    return out
def src_sse():
    H=dict(UA);H["Referer"]="https://www.sse.com.cn/assortment/stock/list/share/"
    out=[]
    for board in ("1","8"):  # 1 = main board A shares, 8 = STAR Market
        q="STOCK_TYPE="+board+"&REG_PROVINCE=&CSRC_CODE=&STOCK_CODE=&sqlId=COMMON_SSE_CP_GPJCTPZ_GPLB_GP_L&COMPANY_STATUS=2%2C4%2C5%2C7%2C8&type=inParams&isPagination=true&pageHelp.cacheSize=1&pageHelp.beginPage=1&pageHelp.pageSize=10000&pageHelp.pageNo=1&pageHelp.endPage=1"
        for attempt in (1,2,3):  # SSE is far away and its TLS handshake sometimes times out
            try:
                j=json.loads(urllib.request.urlopen(urllib.request.Request("https://query.sse.com.cn/sseQuery/commonQuery.do?"+q,headers=H),timeout=60).read());break
            except OSError as e:
                if attempt==3 or isinstance(getattr(e,"reason",e),ssl.SSLCertVerificationError):raise
                time.sleep(5*attempt)
        res=j.get("result") or []
        out+=[[str(r["A_STOCK_CODE"]).strip().zfill(6)+".SS",(r.get("SEC_NAME_FULL") or r.get("FULL_NAME") or r.get("SEC_NAME_CN") or r.get("COMPANY_ABBR") or "").strip(),"Shanghai SE","CN",0,0,0] for r in res if str(r.get("A_STOCK_CODE") or "").strip().isdigit()]
    if len(out)<1000:raise ValueError(f"only {len(out)} SSE rows parsed")
    return out
def src_dropin(spec,fname):
    p=os.path.join("exchange_lists",fname)
    if fname.lower().endswith(".xlsx"):rows=read_xlsx(p)
    else:rows=list(csv.reader(open(p,encoding="utf-8-sig",errors="replace")))
    hr=int(spec.get("header_row",0));hdr=[h.strip() for h in rows[hr]];out=[]
    ci=lambda name:hdr.index(name)
    a=ci(spec["symbol_col"]);b=ci(spec["name_col"]);e=ci(spec["etf_col"]) if spec.get("etf_col") else None
    for r in rows[hr+1:]:
        if len(r)<=max(a,b) or not r[a].strip():continue
        sym=r[a].strip()
        if spec.get("pad"):sym=sym.zfill(int(spec["pad"]))
        out.append([sym+spec.get("suffix",""),r[b].strip(),spec["exchange"],spec.get("country",""),1 if (e is not None and len(r)>e and r[e].strip().upper() in ("Y","YES","1","TRUE","ETF")) else 0,0,0])
    if not out:raise ValueError("no rows parsed; check sources.json column names")
    return out
SRC=[("us","US: Nasdaq Trader + NYSE/other + SEC",src_us),("nse","India: NSE",src_nse),("moex","Russia: Moscow Exchange (ISS)",src_moex),("szse","China: Shenzhen SE",src_szse),("sse","China: Shanghai SE",src_sse),("asx","Australia: ASX",src_asx)]
try:
    spec=json.load(open("exchange_lists/sources.json",encoding="utf-8"))
    for fname,sp in spec.items():
        if fname.startswith("_") or not os.path.exists(os.path.join("exchange_lists",fname)):continue
        SRC.append(("file:"+fname,sp.get("exchange","file")+" (your file "+fname+")",(lambda sp=sp,fname=fname:src_dropin(sp,fname))))
except FileNotFoundError:pass
except Exception as e:print(f"  exchange_lists/sources.json unreadable ({e})")
prev=load("symbols.json") or {}
prevrows=prev.get("rows",[]);status=dict(prev.get("srcs",{}));allrows=[];sok=0;idx=[]
for n,(sid,label,fn) in enumerate(SRC):
    idx.append(sid)
    try:
        r=fn();allrows+= [x+[n] for x in r];status[sid]={"label":label,"n":len(r),"asof":dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),"ok":True};sok+=1
        print(f"Symbols {sid}: {len(r)} listed securities",flush=True)
    except Exception as e:
        old=[x for x in prevrows if len(x)>7 and prev.get("idx",[None]*99)[x[7]]==sid]
        allrows+=[x[:7]+[n] for x in old]
        status[sid]=dict(status.get(sid,{"label":label,"n":len(old)}),ok=False,err=f"{type(e).__name__}: {str(e)[:90]}")
        print(f"Symbols {sid}: skipped ({type(e).__name__}: {str(e)[:90]}); kept {len(old)} earlier rows",flush=True)
if sok:
    allrows.sort(key=lambda x:(x[3],x[0]))
    save("symbols.json",{"asof":dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),"source":"Official exchange lists: Nasdaq Trader and SEC (US), ASX, NSE India, plus any lists in exchange_lists/. Test issues removed. Delisted names can lag until the next refresh.","cols":["symbol","name","exchange","country","etf","cik","deficient","src"],"idx":idx,"srcs":status,"rows":allrows})
    ok+=1;print(f"Symbols total: {len(allrows)}")
if not ok:
    print("Markets: nothing refreshed (network or site blocked?)");sys.exit(1)
