#!/usr/bin/env python3
"""Argos Sentinel local server: serves the site and one small endpoint (/api/refresh) that re-runs refresh.py.
No accounts, no logins, no database. Standard library only.
Binds to 127.0.0.1 (this computer only). The refresh endpoint is refused if you bind to any other address."""
import os,sys,json,time,mimetypes,threading,subprocess
from http.server import ThreadingHTTPServer,BaseHTTPRequestHandler
from urllib.parse import urlparse
B=os.path.dirname(os.path.abspath(__file__))
HOST=os.environ.get("ARGOS_HOST","127.0.0.1");PORT=int(os.environ.get("ARGOS_PORT","8765"))
RF={"running":False,"start":0,"ok":None,"end":0}
class H(BaseHTTPRequestHandler):
    server_version="Argos";protocol_version="HTTP/1.1"
    def log_message(self,*a):pass
    def hdrs(self,code,ctype,n):
        self.send_response(code);self.send_header("Content-Type",ctype);self.send_header("Content-Length",str(n))
        self.send_header("X-Content-Type-Options","nosniff");self.send_header("X-Frame-Options","DENY");self.send_header("Referrer-Policy","no-referrer");self.send_header("Cache-Control","no-store")
        self.end_headers()
    def js(self,code,obj):
        b=json.dumps(obj).encode();self.hdrs(code,"application/json",len(b));self.wfile.write(b)
    def do_GET(self):
        p=urlparse(self.path).path
        if p=="/api/refresh":return self.refresh(False)
        if p=="/":p="/index.html"
        f=os.path.normpath(os.path.join(B,p.lstrip("/")))
        bad=f.endswith((".bat",".py",".db",".log",".txt",".sh")) or not f.startswith(B+os.sep)
        if bad or not os.path.isfile(f):b=b"Not found";return self.hdrs(404,"text/plain",len(b)) or self.wfile.write(b)
        d=open(f,"rb").read();ct=mimetypes.guess_type(f)[0] or "application/octet-stream"
        self.hdrs(200,ct+("; charset=utf-8" if ct.startswith("text/") or ct.endswith("json") else ""),len(d));self.wfile.write(d)
    def do_POST(self):
        if urlparse(self.path).path=="/api/refresh":
            n=int(self.headers.get("Content-Length") or 0)
            if n:self.rfile.read(min(n,10000))
            if self.headers.get("X-Argos")!="1":return self.js(400,{"error":"bad request"})
            return self.refresh(True)
        return self.js(404,{"error":"not found"})
    def refresh(self,start):
        if HOST not in("127.0.0.1","localhost","::1"):return self.js(403,{"error":"refresh is only available when bound to this computer"})
        if start and not RF["running"] and time.time()-RF["start"]>300:
            RF.update(running=True,start=time.time(),ok=None)
            def go():
                try:RF["ok"]=subprocess.run([sys.executable,os.path.join(B,"refresh.py")],cwd=B,timeout=900,capture_output=True).returncode==0
                except Exception:RF["ok"]=False
                RF.update(running=False,end=time.time())
            threading.Thread(target=go,daemon=True).start()
        return self.js(200,{"running":RF["running"],"ok":RF["ok"],"end":RF["end"],"wait":max(0,int(300-(time.time()-RF["start"])))})
if __name__=="__main__":
    s=ThreadingHTTPServer((HOST,PORT),H)
    print(f"Argos Sentinel running at http://{HOST}:{PORT}"+("  (this computer only)" if HOST=="127.0.0.1" else "  WARNING: reachable from other machines, with no HTTPS and no login.")+". Press Ctrl+C or close this window to stop.",flush=True)
    if "--open" in sys.argv:
        import webbrowser,threading as _t;_t.Timer(0.8,lambda:webbrowser.open(f"http://127.0.0.1:{PORT}/")).start()
    try:s.serve_forever()
    except KeyboardInterrupt:pass
