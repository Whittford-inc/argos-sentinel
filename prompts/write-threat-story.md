# Prompt: write or update a Threat story

Use an AI assistant with web search. Paste this with the topic.

> Research "<THREAT OR TOPIC>" and add or update a story in `stories.json` (schema: copy the structure of the existing story).
>
> Research: search for primary sources first (vendor advisories, CISA/NVD, court filings, regulators, original research papers), then reputable reporting. Open every page you cite. Search for opposing views and for anything that contradicts the story. Note each source's date.
> Write, in your own words (no long quotes): `takeaways` (3-5, each with [n]), `timeline` (dated events, each with source numbers), `sections` (what is happening, evidence, Argos assessment with a confidence level and what is NOT verified, questions or actions), a `chart` or `table` only where numbers from the sources are comparable, and `sources` (number, title, publisher, date, url, type). Every factual sentence ends with its [n]. Mark anything not confirmed in two sources as such.
> Rules: no invented URLs, dates, numbers or attributions. If sources conflict (including inside one source), say so. Separate what sources say from your own judgement, and label your judgement as Argos's. Set `severity` (Critical/High/Medium/Low) and `status` (Developing/Stable/Resolved) and say why in the assessment. Keep JSON valid.
> Then open the Threat stories page, check the timeline, citations (every [n] links to a source) and mobile width, and tell me what you could not verify.
