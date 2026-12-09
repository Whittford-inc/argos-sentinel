# Prompt: add a new news source or category

> Add a new category "<NAME>" to the News hub, fed from <SOURCE: file or free API>.
> Steps: (1) write a loader in `build_news.py` that appends rows `[date, "<NAME>", region, country, headline, detail, link]` (the id is added automatically); (2) add the region for each country in the `REG` table; (3) add "<NAME>" to the `cats` list at the end of the `out={...}` line; (4) if it deserves its own page, add it to the `SUB` list in `nav.py`; (5) run `python3 nav.py && python3 build_news.py`.
> Rules: standard library only; free sources only; every row needs a real link; tag geography honestly (use "Global / unassigned" when there is none).
> Verify: start the server, load the News page, check the new chip, the region filter, the CSV download and the console for errors.
