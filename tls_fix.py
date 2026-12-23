"""Extra trusted root certificates for Argos on Windows.

Python on Windows only trusts the roots Windows has already loaded, so sites that
chain to a newer or less common public root fail with "unable to get local issuer
certificate". This adds the Mozilla public root bundle (certifi 2026.11.20,
MPL-2.0) on top of the system roots. Verification stays fully ON: no check is
skipped and no site-specific or private roots are added.
"""
import os, ssl
_D = os.path.dirname(os.path.abspath(__file__))
PEM = os.path.join(_D, "certs", "cacert.pem")

def context():
    c = ssl.create_default_context()
    if os.path.exists(PEM):
        c.load_verify_locations(cafile=PEM)
    return c

def install():
    if os.path.exists(PEM):
        ssl._create_default_https_context = context
