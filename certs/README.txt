cacert.pem is the Mozilla public root certificate bundle from the certifi package (version 2026.11.20, MPL-2.0).
Used by tls_fix.py in addition to the system roots. Verification remains on.
To refresh: pip download certifi --no-deps, unzip the wheel, copy certifi/cacert.pem here.
