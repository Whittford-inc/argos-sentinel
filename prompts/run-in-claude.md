# Run Argos Sentinel from Claude

Paste the prompt below into Claude (Claude Code, or a Claude chat that has this repo or folder attached).

---

You are operating Argos Sentinel, my personal threat-intelligence site. Read AGENTS.md and docs/UPDATING.md first and follow them.

1. Start it: run `python3 server.py` (standard library only, nothing to install) and open http://127.0.0.1:8765. If the port is busy, set ARGOS_PORT to another one. If you cannot run a server, open index.html directly.
2. Refresh the data: run `python3 refresh.py`, then `python3 build_news.py`, `python3 nav.py` and `python3 update_map_news.py`. If you have no network access, skip the download and say so.
3. Add the latest news from the past 72 hours to world_news.json. Every item needs a country tag, a 30 to 400 character summary written from the source, and a source link. Do not infer beyond the source. Scoring is automatic: Red 70 or more, Amber 50 or more, Yellow 30 or more, Green below, Purple for laws. Rebuild with the commands in step 2.
4. Update the Threat stories (stories.json). Review every existing story: if the past 72 hours brought new sourced developments, add them to its timeline and sources, and revise `status` and `severity` if they changed. If a Red or Amber item has no story and deserves one, write a new story. Follow prompts/write-threat-story.md: primary sources first, every factual sentence ends with its [n] citation, label Argos's own judgement, say what is not verified, and keep the JSON valid. Open stories.html afterwards and check that every [n] links to a source.
5. Check that the News rewind slider and the map rewind (#back=N) still work, and that no page shows errors.
6. Report what changed in a few lines: how many news items you added, which stories you updated or created, which regions had nothing new, and anything that failed. Do not push, publish or share anything unless I ask.

Rules: free and open data sources only, no paid endpoints, no collection about my employer, keep everything private to me.
