# Hunt page

`hunt.html` (Research > Hunt) shows Coldtrail, a separate project copied into `vendor/coldtrail`. It checks a log
file in the visitor's browser against hunts, public Sigma rules, indicators and attack patterns. Nothing is uploaded.

- **Don't edit `vendor/coldtrail` by hand.** Change Coldtrail, then copy its files over the folder.
- `hunt.html#story=ID` opens the hunts for a threat story, and `#group=NAME` those for a group. Each story with
  ATT&CK techniques has a "Hunt for this in your logs" button.
- `build_hunt.py` keeps the story list current. `update_all.py` runs it.
- `?embed=argos` gives it Argos's colors and hides its own masthead. The styles are at the end of its `style.css`.
- The indicators are a snapshot of `ARGOS-Data/iocs`. Rebuild them with Coldtrail's `tools/build_ioc.py`. They are left
  out of the hourly update on purpose: 21 MB of new files each time would swell the repository.
- It sits in `vendor/` because the publish workflows copy only named folders, and that is one of them.
