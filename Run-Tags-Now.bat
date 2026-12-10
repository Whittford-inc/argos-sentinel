@echo off
cd /d "%~dp0"
set PYTHONUTF8=1
(
 echo === %date% %time% llm tags now
 python update_llm_tags.py --budget 420
 python build_search_index.py
 python build_country_news_full.py
 echo === finished
) > llm_now.log 2>&1
