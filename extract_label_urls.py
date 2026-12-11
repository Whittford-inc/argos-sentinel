"""Reads headlines and URLs for the labelled rows from the ARGOS-Data release parquet (needs pyarrow, run once; not part of the stdlib-only pipeline).
The parquet parts (articles_90d.parquet.part00 and part01) are read as one file without joining them. Row groups 0 and 1 are the 401,408 rows labelled so far; add more
row groups to GROUPS as the labelling run advances (chunk rg_NNN = row group NNN). Writes C:\\Argos\\bulk\\labels_urls_rg000_001.csv.gz, which build_labels_merge.py reads."""
import io, os, sys, gzip, csv, glob, hashlib
import pyarrow.parquet as pq
D=os.environ.get("PARQUET_DIR") or os.path.expanduser("~/Downloads"); P=[os.path.join(D,"articles_90d.parquet.part00"),os.path.join(D,"articles_90d.parquet.part01")]
class Cat(io.RawIOBase):
    def __init__(s,ps): s.f=[open(p,"rb") for p in ps]; s.sz=[os.path.getsize(p) for p in ps]; s.pos=0; s.tot=sum(s.sz)
    def readable(s): return True
    def seekable(s): return True
    def tell(s): return s.pos
    def seek(s,o,w=0):
        s.pos = o if w==0 else s.pos+o if w==1 else s.tot+o; return s.pos
    def readinto(s,b):
        n=len(b); out=0; pos=s.pos
        while out<n and pos<s.tot:
            k=0; off=pos
            while off>=s.sz[k]: off-=s.sz[k]; k+=1
            s.f[k].seek(off); chunk=s.f[k].read(min(n-out,s.sz[k]-off)); b[out:out+len(chunk)]=chunk; out+=len(chunk); pos+=len(chunk)
        s.pos=pos; return out
def open_pf(): return pq.ParquetFile(io.BufferedReader(Cat(P),buffer_size=1<<20))
if __name__=="__main__":
    pf=open_pf(); md=pf.metadata
    print("rows",md.num_rows,"row groups",md.num_row_groups,[md.row_group(i).num_rows for i in range(min(4,md.num_row_groups))])
    print(pf.schema_arrow.names)
    ids=set()
    B=os.path.expanduser("~/mnt/Argos/bulk/ARGOS-Data/labels/progress")
    for p in glob.glob(B+"/*.csv.gz"):
        for r in csv.DictReader(gzip.open(p,"rt",encoding="utf-8")): ids.add(r["id"])
    for g in range(3):
        t=pf.read_row_group(g,columns=["url"]); u=t.column("url").to_pylist()
        m=sum(1 for x in u if hashlib.md5(x.encode()).hexdigest()[:16] in ids); print("rg",g,len(u),"matches",m)

# ---- extraction ----
import os, gzip, csv, hashlib, sys
pf=open_pf(); out=os.environ.get("LABEL_URLS_OUT") or r"C:\Argos\bulk\labels_urls_rg000_001.csv.gz"
tmp=out+".tmp"; n=0
with gzip.open(tmp,"wt",encoding="utf-8",newline="") as f:
    w=csv.writer(f); w.writerow(["url","title","published_utc","source_domain","primary_place","country_code","language","categories"])
    for g in (0,1):
        t=pf.read_row_group(g,columns=["url","title","published_utc","source_domain","primary_place","country_code","language","categories"]).to_pydict()
        for i in range(len(t["url"])):
            w.writerow([t[c][i] if t[c][i] is not None else "" for c in ["url","title","published_utc","source_domain","primary_place","country_code","language","categories"]]); n+=1
os.replace(tmp,out); print("wrote",n,os.path.getsize(out))
