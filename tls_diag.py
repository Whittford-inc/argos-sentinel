import ssl, socket, os, sys, urllib.request, tempfile, datetime
print("python", sys.version.split()[0], ssl.OPENSSL_VERSION, datetime.datetime.now().isoformat(timespec="seconds"))
print("SSL_CERT_FILE", os.environ.get("SSL_CERT_FILE"), "| paths", ssl.get_default_verify_paths().cafile)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import tls_fix
HOSTS = ["www.federalregister.gov", "services.nvd.nist.gov", "api.weather.gov", "services.swpc.noaa.gov", "api.ioda.inetintel.cc.gatech.edu", "github.com", "www.cisa.gov", "gdeltproject.org"]
def decode(h):
    pem = ssl.get_server_certificate((h, 443), timeout=15)
    f = os.path.join(tempfile.gettempdir(), "diag_cert.pem"); open(f, "w").write(pem)
    d = ssl._ssl._test_decode_cert(f)
    iss = " / ".join("=".join(x[0]) for x in d["issuer"])
    sub = " / ".join("=".join(x[0]) for x in d["subject"])
    return "subject: %s | issuer: %s | notAfter %s" % (sub, iss, d["notAfter"])
for h in HOSTS:
    print("==", h)
    try: print("  presented:", decode(h))
    except Exception as e: print("  presented: ERR", repr(e)[:120])
    for name, ctx in (("default", ssl.create_default_context()), ("tls_fix", tls_fix.context())):
        try:
            urllib.request.urlopen(urllib.request.Request("https://%s/" % h, headers={"User-Agent": "diag"}), timeout=20, context=ctx).read(100)
            print("  %-8s OK" % name)
        except Exception as e: print("  %-8s FAIL %s" % (name, repr(e)[:110]))
