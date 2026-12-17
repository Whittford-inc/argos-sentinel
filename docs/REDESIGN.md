# Argos Sentinel redesign (December 2026)

Branch `redesign/ux-overhaul`. This note records the design system, what changed and why, and what is still open.

## Look brief

1. One brand spark (the iris of the eye), used on the mark, the live dot and focus rings only.
2. Colour belongs to data. Severity and category colours are bright; chrome is ivory on warm near-black.
3. Hairlines and one tone step separate surfaces. No shadows; blur only on the sticky bar and over the globe.
4. Three voices of type: Schibsted Grotesk for UI, Newsreader (with italic) for stories and blog, JetBrains Mono for figures, timestamps and labels.
5. Two densities, never mixed: tight on data pages, calm on reading pages (about 68 characters per line).
6. Stage one thing per screen: the globe on Pulse, the headline on a story.
7. Expand in place and answer within 400 ms. Loading shows the page's shape, never the word alone.
8. Wall mode says less: four figures, one sentence, one headline.

## Files

| File | Role |
|---|---|
| `argos_tokens.css` | The only place colours, fonts, sizes, spacing, radius and motion are defined |
| `apple.css` | Maps the older variable names (`--bg`, `--card`, `--tint`…) onto tokens; all shared components |
| `pulse.css` | Pulse layout, wall mode and state styles (tokens only) |
| `pulse_states.js` | Pulse loading, slow, empty and error states; wall mode and display scale |
| `globe_gui.css` | Map GUI skin (tokens only); inlined into `globe.html` by `update_map_news.py` |
| `argos_nav.js` | The one menu, hub behaviour, skip link, field names |
| `fonts/` | Self-hosted fonts and `LICENSES.md` (SIL OFL 1.1) |
| `design-system/argos-sentinel/MASTER.md` | Output of the ui-ux-pro-max skill, kept as the starting point |

## Palette (contrast on ground `#0B0B0C` / surface `#131315` / raised `#1B1B1E`)

| Token | Hex | Ratio | Use |
|---|---|---|---|
| `--a-ink` | `#F3F1EC` | 17.4 / 16.4 / 15.2 | Text, chosen controls |
| `--a-ink-2` | `#B4B0A8` | 9.1 / 8.6 / 8.0 | Secondary text |
| `--a-ink-3` | `#918D85` | 6.0 / 5.6 / 5.2 | Labels, timestamps |
| `--a-iris` | `#C6F24E` | 15.2 / 14.3 / 13.3 | Brand spark, focus |
| `--a-link` | `#7FB4FF` | 9.3 / 8.7 / 8.1 | Text links |
| `--a-red` | `#FF5A4F` | 6.4 / 6.0 / 5.6 | Critical, stale |
| `--a-orange` | `#FF9F2E` | 9.6 / 9.1 / 8.4 | Amber level |
| `--a-yellow` | `#FFD84A` | 14.2 / 13.4 / 12.4 | Yellow level |
| `--a-green` | `#3DD68C` | 10.5 / 9.9 / 9.2 | Non-threat, healthy |
| `--a-purple` | `#C58BFF` | 8.0 / 7.5 / 7.0 | Law |
| `--a-blue`, `--a-teal`, `--a-pink`, `--a-indigo` | see file | 7.1 or better | Categories and chart series |

Chosen controls are ink on ivory (17.4:1). The old white on `#0A84FF` pair (3.65:1) is gone.

## Where the skill's output was overridden

| Skill said | Used instead | Why |
|---|---|---|
| Pattern "Horizontal Scroll Journey" | Dense app layout | It is a landing-page pattern; this is a tool |
| Background `#F8FAFC`, text `#1E3A8A` | Dark ground and ivory ink | Dark theme is a hard constraint |
| Primary `#1E40AF`, secondary `#3B82F6` | Ivory controls, colour on data only | Blue-on-dark with glow is the look being avoided |
| Fira Code and Fira Sans via Google Fonts | Schibsted Grotesk, Newsreader, JetBrains Mono, self-hosted | No third-party requests; needs an editorial voice |
| "Minimal glow (text-shadow)" | No glow | Conflicts with hairline surfaces |
| Icons from Heroicons or Lucide | Small self-drawn set matching the eye mark | Avoid a default icon pack |

The installed skill version has no `--tokens css` or `--preview` flag, so the token file was written by hand.

## Navigation

Before: ten words (Home, Map, News, Cyber, World, Research, Link graph, Data Lab, Alerts, System), and a different menu on Pulse and on the Map.

After, on every page: **Pulse, Map, News, Cyber, World, Research**, then icons for Alerts and System, and one search. Link graph and Data Lab sit under Research. No page was removed; every page is still in quick jump (`/` or Ctrl+K).

## Deliberate authored moves

- Newsreader with italic for story and blog headlines, standfirsts, pull quotes and the Pulse caption line.
- The Argos eye as the loading mark (lid blinks, iris ring pulses) and as the only place the brand colour appears.
- Severity as small squares and left rules, not rows of round dots.
- Film grain at 3% over the ground (self-made SVG noise).
- Mono datelines and "as of" stamps, set like a wire service.

## Pulse states

| State | What shows |
|---|---|
| Loading | Eye mark, "Getting the latest picture", skeleton rails |
| Slow (4 s, 15 s) | "Still fetching the summary", then "Slow connection" with Try again |
| Failed | "No live data right now", the cause in plain words (network, HTTP status, missing file, empty file), last good time, Try again, Check feed status, Open the map |
| Empty file | Treated as a failure, never shown as zeros |

Panels appear as soon as the summary arrives. The globe's intro still plays behind them.

## Wall mode

Press **W**, or open `pulse.html?wall=1`. It hides the menu, hints, layer toggles and secondary panels, keeps four counters, one summary sentence, the rotating headline, the focus country and the caption, and scales everything to the screen. On screens 2200 px or wider the normal view also scales up.

## Stays, changes, goes

| Stays | Changes | Goes (for approval before push) |
|---|---|---|
| Every page and feature | One menu, one search, one type system | The blue and purple background glow |
| Keyboard: Space, arrows, O, F, H, `/` | Hub views use the page scrollbar | The scan line and glitch-on-hover effects |
| Rewind, layers, Data Lab, story tools | Blog posts open at their own URL | The lightning glyph on buttons |
| Severity colours and their meaning | Report link moves to the page end | The centre spinner on Pulse |
| Data pipeline, JSON, CI | Pulse panels appear at once | The second search button on Pulse |

## Known gaps

- `globe.html` is a compiled bundle. Its menu, frame and GUI are on tokens; colours set inside its own script (panel text, layer chips, dossier) are not.
- `build_*.py` templates were left alone as instructed, so generated pages still carry small inline style blocks. `apple.css` overrides them; the inline colour literals remain in those files.
- Story pages keep the report tools above the body, restyled as a quiet tool line.
- The stories index still lists every story on one page.

## Data Lab fidelity

Matching, naming, chance-tested links and the new workbench layout are written up in `DATALAB-FIDELITY.md`.
