# Argos Sentinel redesign: Phase 4 re-test

Branch `redesign/ux-overhaul`, 11 commits on top of `2d9fe5c`. Not pushed. Same method as Phase 1: local server, headless Chrome 158, five sizes (375, 768, 1280, 1920, 3840x2160), plus state, keyboard and self-test runs. Screenshots were skipped at the owner's request.

## Before and after

| Measure | Before | After | Note |
|---|---|---|---|
| Nielsen heuristics (my scoring) | 26 / 50 | 37 / 50 | Biggest moves: error recovery 1 to 4, user control 2 to 4, consistency 2 to 4, minimalist design 2 to 4 |
| WCAG 2.2 AA areas failing | 6 | 2 | Left: target size on the Map at desktop width; reduced motion only partly honoured on Pulse |
| Text failing contrast | News 29, hubs 4 to 7, story 2, Data Lab 2, Map 131 | 0 on every page measured | New palette; Map greys lifted by the GUI stylesheet |
| Controls under 24 px | News 46, Alerts 189, story 96, blog post 40, Map 45 | 0, 0, 0, 0, 35 | Map leftovers are links and buttons inside the compiled bundle |
| Unlabelled fields | 2 (Map) | 0 | |
| Globe canvases with a name | 0 of 2 pages | 2 of 2 | |
| Skip link | Pulse only, second tab stop | Every page, first tab stop | |
| Navigation landmark | Missing on News, hubs, Data Lab | Present on every page | |
| Visible or screen-reader h1 | Missing on hubs and Data Lab | Present on hubs; Data Lab's is still hidden by its own page rule | |
| Skill violations | 16 | 6 | Left: 44 px targets for list links, text under 12 px in the Map bundle, reduced motion (partial), motion count on Pulse (15 running animations, was 17), flag emoji in the Map dossier, per-page font sizes not yet on the scale |
| Generic-AI-look flags | 5, plus 1 mild | 2 mild | Left: cyan and magenta outlines drawn by the Map bundle's own script; flag emoji in the dossier |
| Top menu items | 10 words, three different menus | 6 words and 3 icons, one menu | Pulse, Map, News, Cyber, World, Research; Alerts, System, Search |
| Search controls on Pulse (phone) | 2 | 1 | |
| Clicks: task 1 / 2 / 3 | 0 / 2 / 3 | 0 / 2 / 3 | Counts are unchanged; the dead ends are gone (see below) |
| Pulse weight at load | 5.6 MB | 0.8 MB | The 5 MB labels file now loads after the page is idle and is cacheable |
| Hub page weight at load | 5.2 MB | 0.3 MB | Shell only; the embedded view still loads its own data |
| Pulse first paint (local) | 160 ms | 148 ms | Same machine as the server, so this is render cost only |
| Pulse time to first counters | Not measurable | Not measurable | See "Could not verify" |
| Self-test | 12 ok, 3 warn, 0 fail | 12 ok, 3 warn, 0 fail | Same three warnings; none relate to this work |
| Console errors introduced | n/a | None | Pre-existing 404s for missing data files remain |

## Phase 1 findings: status

| ID | Finding | Status |
|---|---|---|
| F01 | Hub tabs blank on the local server | Fixed (`SAMEORIGIN`) |
| F02 | No wall mode | Fixed: press W or `?wall=1`; checked at 3840x2160 |
| F03 | Black screen on failed load | Fixed: tested abort, HTTP 500, empty file, invalid JSON |
| F04 | Blog post link opens stories | Fixed: posts keep their own URL |
| F05 | Scroll inside scroll on hubs | Fixed: the embedded view grows to full height; the address bar follows the open story |
| F06 | Pulse and Map off the stylesheet | Pulse: fixed (tokens, no literals in its CSS). Map: frame, menu and GUI on tokens; colours inside the bundle's script are not |
| F07 | Three menus | Fixed |
| F08 | Menu covers the logo | Fixed (brand and menu share a grid) |
| F09 | Pulse panels collide | Fixed at 768, 1024, 1280, 1920 and 3840 (grid). Phone layout kept, with the overlapping search removed |
| F10 | Search twice | Fixed on Pulse. The Map keeps its separate "search country" box; it does a different job |
| F11 | Fonts named but not loaded | Fixed: three self-hosted families |
| F12 | Small targets | Fixed on News, Alerts, stories, blog. Map: partly |
| F13 | Contrast | Fixed |
| F14 | Text under 12 px | Pulse: 103 nodes down to 28 at 1280. Map: 786 down to 664 |
| F15 | Unnamed globe and filters | Fixed |
| F16 | 5 MB file on every page | Deferred and cacheable, skipped on hub shells. It still loads on pages with headlines |
| F17 | Loading has no skeleton or timeout | Fixed: skeleton, 4 s and 15 s messages |
| F18 | Empty data shown as zero | Fixed |
| F19 | Story reads as a report | Partly: serif headline, mono dateline, quiet tool line, 68-character measure. Tools are still above the body |
| F20 | 250 stories on one page | Not changed. Cards render lazily; ordering is unchanged |
| F21 | Blog typography | Fixed |
| F22 | Three rows of identical pills | Fixed: views are tabs, filters are compact chips |
| F23 | Duplicate Cyrillic alerts on News | Not changed (data, not styling) |
| F24 | Two menu items active | Fixed |
| F25 | Landmarks, headings, skip link | Fixed, except Data Lab's hidden h1 |
| F26 | Reduced motion on Pulse | Partly: auto-rotation is switched off in code and CSS animations stop; the canvas still changes |
| F27 | Country panel has 10 tabs | Not changed (inside the bundle) |
| F28 | Cyan HUD leftovers | Pulse: fixed. Map: partly |
| F29 | Floating buttons over content | Fixed: report link sits at the page end; Pulse's sound button has its own slot |
| F30 | Pulse data waits for the globe intro | Changed in code: panels show when the data is in. Not measurable here |
| F31 | Missing data files (404) | Not changed |
| F32 | Galaxy link to `science.html` | Kept as a feature; it now links straight to the Science view |
| F33 | Heading extracts as "Args" | Fixed: real text added for copy, find and search |
| F34 | Internal step names on Status | Not changed |
| F35 | Local server caching, HEAD | Not changed |
| F36 | News at 1920 and 3840 would not capture | Captured this time at 768 and up; the 375 capture timed out once and passed on re-run |

## Against the look brief

| Rule | Result |
|---|---|
| One brand spark | Met: the iris colour appears on the mark, focus rings and the wall tag only |
| Colour on data only | Met on pages using the shared stylesheet. The Map bundle still colours its own chrome |
| Hairlines, no shadows | Met, except menu dropdowns (one shadow, for separation over content) |
| Three type voices | Met |
| Two densities | Met for blog and stories versus data pages |
| Stage one thing | Met on Pulse and reading pages. News is still a long list |
| Expand in place, 400 ms | Partly: hubs and stories expand in place; no new pulse-to-confirm was added to existing actions |
| Wall mode says less | Met |

Compared with the five reference shots: the density and tooltip-style mono labels follow shot 1, the single-accent restraint follows shots 2 and 3, the reading pages follow shot 4's calm large type, and Pulse stages the globe alone as shot 5 stages its orb. It does not match them in polish of illustration or custom charts; chart styling was not touched.

## Could not verify

- **Pulse time to data on a real GPU.** Headless Chrome draws WebGL in software and blocks for about 18 s before and after, so it cannot show the change. By the page's own formula the old delay was the eye-ring intro plus 2.15 s; the new code shows panels when the data arrives.
- **The live site.** Nothing is pushed, so GitHub Pages was not re-tested.
- **Screen reader and real touch devices.** Still measured from the DOM only.
- **Reduced motion, visually.** Confirmed in code and by animation count, not by eye.
- **The O key.** Still no observable state change in the test, same as before.
- **Markets, Link graph and the other pages outside the Phase 1 scope.** They inherit the tokens and menu but were not individually checked.

## Unresolved

1. Map bundle internals: text sizes, small controls, dossier tabs and its own colours need a change where the bundle is compiled.
2. `build_*.py` templates still emit inline style blocks with literal colours. They were left alone as instructed; `apple.css` overrides them.
3. `globe.html` and `country-news.html` were rebuilt for testing but are not committed, to avoid clashing with the hourly data commits. The next data run rebuilds them with the new menu and skin.
4. Stories index length and ordering; duplicate automated alerts on News.
5. Data Lab's hidden h1.

## Next three improvements

1. Give stories a true article layout: standfirst first, tools in a side rail, and a paged index sorted by update time. This needs a small change in `stories.html`'s render function.
2. Restyle the Map from its source so its panels, chips and dossier use the tokens and the dossier drops to four tab groups.
3. Measure Pulse on a visible browser after push, then trim the labels file so pages with headlines do not need 5 MB for tags.
