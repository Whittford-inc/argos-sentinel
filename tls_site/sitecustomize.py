# Loaded automatically by Python when this folder is on PYTHONPATH (set by update_all.py).
try:
    import os, sys
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    import tls_fix
    tls_fix.install()
except Exception:
    pass
