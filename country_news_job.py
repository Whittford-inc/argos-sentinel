#!/usr/bin/env python3
"""Background job started by update_all.py: fetch country headlines, tag them with the local Llama model (skipped if Ollama is off), then rebuild the map news."""
import subprocess,sys,os
H=os.path.dirname(os.path.abspath(__file__));env=dict(os.environ,PYTHONUTF8="1")
for s in ("update_country_news.py","update_llm_tags.py","build_city_news.py","update_map_news.py","build_country_news_full.py"):
    print("==",s,flush=True);subprocess.run([sys.executable,s],cwd=H,env=env)
