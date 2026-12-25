#!/usr/bin/env python3
"""Builds the Argos Sentinel blog from plain-text posts. Standard library only; safe to run repeatedly.
Each post is blog_src/<slug>.txt: line 1 = title, line 2 = "Mon D, YYYY · byline", then the body, one paragraph per line.
Timelines use the threat-story format: one "YYYY-MM-DD | headline | detail [n]" row per line under a "Timeline" heading.
Headings, lists and tables are recognised from the lists below (extend HEAD2/HEAD3/TABLES for a new post).
Writes blog.html (index, newest first) and blog-<slug>.html for each post, using the page shell of about.html."""
import os, re, html, glob, datetime
H = os.path.dirname(os.path.abspath(__file__)); E = html.escape
HEAD2 = {"Who signs off", "Why now", "What the law does", "The fight at home", "The view from abroad", "What companies need to know", "What to watch next", "Executive Summary", "What to do in the next 72 hours", "Timeline", "Additional Angles", "How confident are we?", "ATT&CK Mapping and Detection Ideas", "Conclusion and Recommendations", "What would change our assessment", "Indicators and Data Notes", "Sources and Additional Resources", "References"}
HEAD3 = {"The case for it", "The case against it", "Press freedom", "Business", "Moscow", "Kyiv", "Washington and Europe", "What we see", "Why it matters", "Four traits that repeat across both frameworks", "Behaviours defenders can hunt", "Trust relationships were the fastest path", "Fortra's products were already being exploited before patch", "Cobalt Strike abuse was already falling", "Operators leave artefacts", "Model access is part of the attack surface", "Disclosure and regulatory exposure", "Power BI Report Server", "Hunting questions", "Indicators", "Vulnerabilities referenced", "How we used the Argos data", "Additional Sources Used in the Final Revision", "Starting data", "Outside pages read in full", "Outside pages used from search results only", "Fortra and Cobalt Strike", "ARTEX, VAPOR PANDA and Storm-0940", "Cairn and MONAI Label", "Intersolve and gift-card fraud", "Patches and vendor advisories"}
# (header cells, text the table ends before, column to show in monospace or None)
TABLES = [(["Date (2026)", "Event"], "Pattern 1:", None), (["Trait", "ARTEX evidence", "Cairn evidence"], "The Power BI case", None), (["Vendor", "Release", "What changed", "Exploitation reported"], "Sources: Apache", None), (["Claim", "Confidence", "Basis"], "ATT&CK Mapping", None), (["Observed behaviour", "Technique", "Detection idea"], "Hunting questions", None), (["Priority", "Action", "Pattern"], "What would change", None), (["Type", "Value", "Context"], "Vulnerabilities referenced", 1), (["CVE", "Product", "Note"], "How we used the Argos data", 0)]
FIG = '<figure class="bfig"><svg viewBox="0 0 780 380" role="img" aria-label="Log-scale comparison of attacker times, campaign and outage windows, and the Apache fix gap" style="width:100%;max-width:780px;font:12px var(--font)"><text x="0" y="26" fill="#c7c7cc">Cairn: GitHub secret search to cloud key store (Vectra)</text><rect x="330" y="14" width="48" height="16" rx="3" fill="#0a84ff"/><text x="384" y="26" fill="#fff" font-weight="700">5 minutes</text><text x="0" y="66" fill="#c7c7cc">Cairn: flaw discovery to root on MONAI Label (Amazon)</text><rect x="330" y="54" width="71" height="16" rx="3" fill="#0a84ff"/><text x="407" y="66" fill="#fff" font-weight="700">11 minutes</text><text x="0" y="106" fill="#c7c7cc">Storm-0940: first targeting to privileged access (Microsoft)</text><rect x="330" y="94" width="153" height="16" rx="3" fill="#0a84ff"/><text x="489" y="106" fill="#fff" font-weight="700">under 3 hours</text><text x="0" y="146" fill="#c7c7cc">Cairn: failed 148-action effort against a Redis server (Amazon)</text><rect x="330" y="134" width="203" height="16" rx="3" fill="#0a84ff"/><text x="539" y="146" fill="#fff" font-weight="700">16 hours</text><text x="0" y="186" fill="#c7c7cc">Storm-1175: GoAnywhere exploited before the fix (Microsoft)</text><rect x="330" y="174" width="272" height="16" rx="3" fill="#ff9f0a"/><text x="608" y="186" fill="#fff" font-weight="700">7 days</text><text x="0" y="226" fill="#c7c7cc">Intersolve: implied outage length (company timeline)</text><rect x="330" y="214" width="283" height="16" rx="3" fill="#ff9f0a"/><text x="619" y="226" fill="#fff" font-weight="700">about 10 days</text><text x="0" y="266" fill="#c7c7cc">VAPOR PANDA: ARTEX campaign window (CrowdStrike)</text><rect x="330" y="254" width="286" height="16" rx="3" fill="#ff9f0a"/><text x="622" y="266" fill="#fff" font-weight="700">11 days</text><text x="0" y="306" fill="#c7c7cc">Apache: critical fix 2.4.71 to 2.4.72 (vendor release gap)</text><rect x="330" y="294" width="313" height="16" rx="3" fill="#8e8e93"/><text x="649" y="306" fill="#fff" font-weight="700">28 days</text><text x="0" y="372" fill="#8e8e93">Log scale from 1 minute to 100,000 minutes. Blue: attacker actions. Orange: campaign and outage windows. Grey: vendor release gap.</text></svg></figure>'
TLROW = re.compile(r"^(\d{4}-\d{2}-\d{2}) \| (.+?) \| (.+)$")
def inline(t): return E(t)
def table(head, cells, mono):
    n = len(head)
    if len(cells) % n: raise SystemExit("table %s: %d cells not divisible by %d" % (head[0], len(cells), n))
    rows = [cells[i:i + n] for i in range(0, len(cells), n)]
    def td(i, c): return "<td>" + ("<code>%s</code>" % inline(c) if i == mono else inline(c)) + "</td>"
    return '<div class="btb"><table><thead><tr>' + "".join("<th>%s</th>" % inline(c) for c in head) + "</tr></thead><tbody>" + "".join("<tr>" + "".join(td(i, c) for i, c in enumerate(r)) + "</tr>" for r in rows) + "</tbody></table></div>"
def body(lines, links=None):
    lines = [x.rstrip() for x in lines]; out = []; i = 0; first_ol = True; links = links or {}; in_refs = False
    while i < len(lines):
        ln = lines[i].rstrip()
        if not ln: i += 1; continue
        tb = next((t for t in TABLES if lines[i:i + len(t[0])] == t[0]), None)
        if tb:
            j = i + len(tb[0]); cells = []
            while j < len(lines) and not lines[j].startswith(tb[1]) and lines[j].strip() not in HEAD2 | HEAD3: cells.append(lines[j].strip()); j += 1
            out.append(table(tb[0], cells, tb[2])); i = j; continue
        if TLROW.match(ln):  # story-style timeline rows: "YYYY-MM-DD | headline | detail [n]"
            ev = []
            while i < len(lines) and TLROW.match(lines[i].rstrip()): ev.append(TLROW.match(lines[i].rstrip()).groups()); i += 1
            out.append('<ul class="tl">' + "".join('<li><div class="d">%s</div><h4>%s</h4><p>%s</p></li>' % tuple(inline(x) for x in e) for e in ev) + "</ul>"); continue
        if ln in HEAD2 or re.match(r"^Pattern \d: ", ln):
            in_refs = (ln == "References"); out.append("<h2>%s</h2>" % inline(ln)); i += 1; continue
        if ln in HEAD3: out.append("<h3>%s</h3>" % inline(ln)); i += 1; continue
        if re.match(r"^\d+\.\s{1,3}\S", ln):
            items = []; nums = []
            while i < len(lines) and re.match(r"^\d+\.\s{1,3}\S", lines[i].rstrip()): nums.append(int(lines[i].split(".", 1)[0])); items.append(re.sub(r"^\d+\.\s+", "", lines[i].rstrip())); i += 1
            if in_refs:
                out.append('<ol class="refs" start="%d">' % nums[0] + "".join('<li><a href="%s" rel="noopener noreferrer" target="_blank">%s</a></li>' % (E(links[n], quote=True), inline(t.strip())) if n in links else "<li>%s</li>" % inline(t.strip()) for n, t in zip(nums, items)) + "</ol>"); continue
            def li(t):
                if first_ol and len(items) == 5 and "." in t: a, b = t.split(". ", 1) if ". " in t else (t, ""); return "<li><b>%s.</b> %s</li>" % (inline(a), inline(b))
                return "<li>%s</li>" % inline(t)
            out.append("<ol>" + "".join(li(t) for t in items) + "</ol>"); first_ol = False; continue
        if ln.startswith("• "):
            items = []
            while i < len(lines) and lines[i].startswith("• "): items.append(lines[i][2:].rstrip()); i += 1
            out.append("<ul>" + "".join("<li>%s</li>" % inline(t) for t in items) + "</ul>"); continue
        if ln.startswith("The blue bars time"): out.append(FIG)
        out.append("<p>%s</p>" % inline(ln)); i += 1
    return "\n".join(out)
CSS = """<style>.post{max-width:760px;margin:0 auto}.post h1{font:700 34px/1.15 var(--font);letter-spacing:-.025em;margin:8px 0 6px}.post h2{font:700 24px/1.2 var(--font)!important;letter-spacing:-.02em!important;text-transform:none!important;color:var(--label)!important;margin:34px 0 8px}.post h3{font:600 18px/1.3 var(--font)!important;text-transform:none!important;letter-spacing:0!important;color:var(--label)!important;margin:22px 0 6px}.post p,.post li{font:400 17px/1.6 var(--font)}.post li{margin:6px 0}.bby{color:var(--label2);font-size:14px;margin:0 0 18px}.btb{overflow-x:auto;margin:14px 0}.btb table{border-collapse:collapse;width:100%;font-size:14px}.btb th,.btb td{padding:8px 10px;border-bottom:1px solid var(--sep);text-align:left;vertical-align:top}.btb th{font-weight:600;color:var(--label2)}.btb code,.post code{font:13px var(--mono);word-break:break-all}.bcard{display:block;padding:18px;border-radius:16px;background:var(--card);box-shadow:var(--shadow);margin:12px 0;color:inherit;text-decoration:none!important}.bcard .bt{font:700 21px/1.25 var(--font)!important;color:var(--label)!important;text-transform:none!important;letter-spacing:-.01em!important;margin:4px 0 6px}.bcard p{margin:4px 0}.bcard:hover{transform:translateY(-1px)}.bback{font-size:14px}.post ul.tl{list-style:none;margin:10px 0 10px 6px;padding:0 0 0 18px;border-left:2px solid var(--sep)}.post .tl li{position:relative;margin:0;padding:0 0 16px 14px}.post .tl li::before{content:"";position:absolute;left:-25px;top:6px;width:10px;height:10px;border-radius:50%;background:var(--tint)}.post .tl .d{font:600 13px var(--font);color:var(--label2)}.post .tl h4{font:600 16px/1.3 var(--font);margin:2px 0;color:var(--label)}.post .tl p{font:400 15px/1.5 var(--font);margin:2px 0;color:var(--label2)}</style>"""
def shell():
    s = open(os.path.join(H, "about.html"), encoding="utf-8").read(); i = s.index("<main"); return s[:i], s[s.index("<footer"):]
def page(head, foot, title, desc, main):
    head = re.sub(r"<title>.*?</title>", lambda m: "<title>%s</title>" % E(title), head, count=1, flags=re.S)
    head = re.sub(r'<meta name="claude:search" content=".*?">', lambda m: '<meta name="claude:search" content="%s">' % E(desc, quote=True), head, count=1, flags=re.S)
    return head.replace("</head>", CSS + "</head>", 1) + "<main>" + main + "</main>\n" + foot
posts = []
for p in sorted(x for x in glob.glob(os.path.join(H, "blog_src", "*.txt")) if not x.endswith(".links.txt")):
    L = open(p, encoding="utf-8").read().split("\n"); slug = os.path.splitext(os.path.basename(p))[0]
    title = L[0].strip(); date, _, by = L[1].partition("·"); date = date.strip(); by = by.strip() or "Argos Sentinel"
    d = datetime.datetime.strptime(date, "%b %d, %Y").date(); rest = L[2:]
    intro = next((x for x in rest[rest.index("Executive Summary") + 1:] if x.strip() and not re.match(r"^\d+\.", x)), "") if "Executive Summary" in rest else ""
    lk = {}
    lp = os.path.join(H, "blog_src", slug + ".links.txt")
    if os.path.exists(lp):
        for r in open(lp, encoding="utf-8").read().splitlines():
            if "\t" in r: a, b = r.split("\t", 1); lk[int(a)] = b.strip()
    posts.append(dict(links=lk, slug=slug, title=title, date=date, iso=d.isoformat(), by=by, rest=rest, intro=intro))
posts.sort(key=lambda x: x["iso"], reverse=True)
head, foot = shell()
for x in posts:
    main = '<article class="post"><p class="bback"><a href="blog.html">← All posts</a></p><h1>%s</h1><p class="bby"><time datetime="%s">%s</time> · %s</p>%s<p class="bby" style="margin-top:28px">Argos Sentinel is a personal, open-source project. This post describes patterns in public reporting and is not a verified intelligence product; check the sources before acting.</p></article>' % (E(x["title"]), x["iso"], E(x["date"]), E(x["by"]), body(x["rest"], x["links"]))
    open(os.path.join(H, "blog-%s.html" % x["slug"]), "w", encoding="utf-8").write(page(head, foot, "Argos Sentinel · " + x["title"], x["title"], main))
cards = "".join('<a class="bcard" href="blog-%s.html"><div class="m">%s · %s</div><h2 class="bt">%s</h2><p class="m">%s</p></a>' % (x["slug"], E(x["date"]), E(x["by"]), E(x["title"]), E((x["intro"][:240] + "…") if len(x["intro"]) > 240 else x["intro"])) for x in posts)
main = '<div class="post"><h1>Blog</h1><p class="m">Longer write-ups from the Argos Team.</p>%s</div>' % (cards or '<p class="m">No posts yet.</p>')
open(os.path.join(H, "blog.html"), "w", encoding="utf-8").write(page(head, foot, "Argos Sentinel · Blog", "Blog: longer write-ups and analysis from Argos Sentinel", main))
print("blog: %d post(s) built" % len(posts))
