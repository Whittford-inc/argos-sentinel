#!/usr/bin/env python3
"""Argos Sentinel: one identity per entity, and the association statistics, for the builders. Standard library only.

This is the Python twin of datalab_fidelity.js. The Data Lab page, build_tone_edges.py and build_graph.py must give the
same thing the same key, or their files cannot be joined. tests/entity_canon_tests.json holds names with the key the page
gives them; tests/test_entities.py checks that this module agrees. Change a rule in both files, then re-run the tests.

  canon(name, typ)   spelling-independent form of a name: "LockBit 3.0", "lockbit black" -> "lockbit"; "Agent Tesla",
                     "AgentTesla" -> "agenttesla"; "Lazarus Group" -> "lazarus"; "INC Ransom" -> "inc"
  Registry(...)      built from actor_links.json, threat_feeds.json and kev.json: which keys are the same thing
                     (a leak-site brand and its ransomware family), which only share a name, and the display label
  reg.key(typ, name) the node key used everywhere: "ac:apt28", "rg:lockbit", "vd:microsoft"
  dup_key(title)     copies of one article count once; letters and digits of every script are kept
  pub(url)           the publisher: the registrable domain of a link
  g2, chi1, bh       signed log-likelihood ratio for a 2x2 table, its p-value, and Benjamini-Hochberg q-values
  week_of(date)      the Monday of the ISO week, as YYYY-MM-DD
"""
import json, math, os, re, unicodedata

VARIANT = {"lockbitblack": "lockbit", "lockbitgreen": "lockbit", "lockbitsupp": "lockbit", "lockbit2": "lockbit", "lockbit3": "lockbit",
           "lockbit4": "lockbit", "lockbit5": "lockbit", "blackcatalphv": "blackcat", "alphv": "blackcat", "alphvblackcat": "blackcat", "incransom": "inc"}
TAIL_ORG = re.compile(r"\s+(?:group|team|gang)$")
TAIL_KIND = re.compile(r"\s+(?:ransomware|malware|stealer|loader|botnet|trojan|backdoor|rat)$")
TAIL_GLUE = re.compile(r"^(.{4,}?)(?:ransomware|stealer|loader)$")
TAIL_GLUE_ORG = re.compile(r"^(.{6,}?)(?:group|team)$")
CORP = re.compile(r",?\s+(?:inc|corp|corporation|ltd|llc|gmbh|co)\.?$")
_V1 = re.compile(r"[\s_-]+v?\d{1,2}(?:\.\d+)+(?=[\s_-]|$)"); _V2 = re.compile(r"[\s_.-]+v\d+$"); _V3 = re.compile(r"\s+\d(?:\.\d)?$")
_PAREN = re.compile(r"\s*\([^)]*\)\s*$"); _DASH = re.compile("[\u2010-\u2015]"); _WS = re.compile(r"\s+"); _NONAL = re.compile(r"[\W_]+")
# leak-site names that ATT&CK tracks as a group of the same name
RANSOM_OPS = set("play inc medusa bianlian blackbasta rhysida akira qilin royal blacksuit lockbit ragnarlocker cuba avoslocker vicesociety daixin moneymessage embargo ransomhub hive conti".split())
KEYED = {"ac", "mw", "rg", "vd", "lm"}


def _ver(x): return CORP.sub("", _V3.sub("", _V2.sub("", _V1.sub("", x)))).strip()


def _cut(x, rx):
    m = rx.search(x)
    return x[:m.start()] if m and len(x) - len(m.group(0)) >= 3 else x


def _strip(name, words):
    s = _WS.sub(" ", _DASH.sub("-", unicodedata.normalize("NFKC", "" if name is None else str(name)).lower())).strip()
    s = _ver(_PAREN.sub("", s))
    if words:
        # at most one organisation word and one kind word: "Akira Ransomware Group" -> akira, "Silent Ransom Group" -> silent ransom, "INC Ransom" -> inc
        s0 = s; s = _ver(_cut(s, TAIL_ORG)); s = _ver(_cut(s, TAIL_KIND))
        if s == s0 and re.match(r"^\S+\s+ransom$", s): s = re.sub(r"\s+ransom$", "", s)
    q = _NONAL.sub("", s)
    if words:
        g = TAIL_GLUE_ORG.match(q)
        if g: q = g.group(1)
        g = TAIL_GLUE.match(q)
        if g: q = g.group(1)
    return q or s


def strict(name):
    """Versions and spacing removed, type words kept ("medusaransomware")."""
    return _strip(name, False)


def canon(name, typ=None, over=None):
    st = _strip(name, False)
    if typ == "mw" and over and st in over: return over[st]
    q = _strip(name, True)
    return VARIANT.get(q, q)


class Registry:
    """Which keys are the same thing. Built from ATT&CK (groups, software), the ransomware and malware feeds and KEV vendors."""

    def __init__(self, actor_links=None, threat_feeds=None, kev=None):
        self.same = {}; self.g = {}; self.s = {}; self.label = {}; self.amb = set(); self.over = {}
        AL = actor_links or {}
        by = {}
        for s in AL.get("soft", []): by.setdefault(_strip(s["n"], True), set()).add(_strip(s["n"], False))
        for loose, sts in by.items():          # two ATT&CK software entries that differ by more than a version must not merge (MEDUSA, a botnet, and Medusa Ransomware)
            if len(sts) > 1:
                for st in sts: self.over[st] = st
        for g in AL.get("groups", []):
            k = "ac:" + canon(g["n"]); self.g[k] = g; self.label[k] = g["n"]
        for s in AL.get("soft", []):
            k = "mw:" + canon(s["n"], "mw", self.over); self.s.setdefault(k, []).append(s)
            if len(self.s[k]) > 1: self.label[k] = _disp_base(s["n"])
            else: self.label.setdefault(k, s["n"])
        feeds = (threat_feeds or {}).get("feeds", {}); rgs = {}
        for i in (feeds.get("ransomware") or {}).get("items", []):
            if i.get("g"): rgs.setdefault(canon(i["g"]), i["g"])
        for f in ("threatfox", "bazaar"):
            for i in (feeds.get(f) or {}).get("items", []):
                g = str(i.get("g") or "").strip()
                if g: self.label.setdefault("mw:" + canon(g, "mw", self.over), g)
        for v in (kev or {}).get("vulnerabilities", []):
            if v.get("vendorProject"): self.label.setdefault("vd:" + canon(v["vendorProject"]), v["vendorProject"])
        for c, name in rgs.items():
            kr, km, ka = "rg:" + c, "mw:" + c, "ac:" + c; self.label.setdefault(kr, name)
            if ("mw:" + c + "ransomware") in self.s: km = "mw:" + c + "ransomware"        # kept apart from a namesake above
            if km in self.s and (km != "mw:" + c or c not in self.over):                  # the leak-site brand and its ransomware family are one operation
                self.same[km] = kr; self.s[kr] = self.s[km]
                if km in self.label: self.label[kr] = self.label[km]                     # shown under the reference spelling
            g = self.g.get(ka)
            if g:
                if c in RANSOM_OPS or any(_strip(sn, True) == c for sn in g.get("s", [])):
                    self.same[ka] = kr; self.g[kr] = g; self.label[kr] = g["n"]
                else: self.amb.add(c)                                                   # same name, no documented tie: keep apart

    @classmethod
    def load(cls, here):
        def jl(n):
            try: return json.load(open(os.path.join(here, n), encoding="utf-8"))
            except Exception: return None
        return cls(jl("actor_links.json"), jl("threat_feeds.json"), jl("kev.json"))

    def key(self, typ, name):
        k = typ + ":" + (canon(name, typ, self.over) if typ in KEYED else str(name).lower())
        return self.same.get(k, k)

    def migrate(self, old_key):
        """An old-style key ("mw:lockbit 3.0") to the one identity now used ("rg:lockbit")."""
        i = old_key.find(":")
        return self.key(old_key[:i], old_key[i + 1:]) if i > 0 and old_key[:i] in KEYED else old_key


def _disp_base(n): return re.sub(r"\s+\d(?:\.\d)?$", "", re.sub(r"[\s_-]+v?\d{1,2}(?:\.\d+)+$", "", str(n)))


# ---------- one-word names that are also everyday words ----------
EVERYDAY = re.compile(r"^(?:pear|aurora|everest|genesis|shard|vortex|interlock|inception|royal|cuba|hive|space|bears|chaos|dragon|global|brain|frag|fog|abyss|trinity|underground|embargo|nitrogen|termite|kraken|orca|nova|cactus|meow|morpheus|play|lynx|cloak|hunters|mind|safe|payload|wallstreet|redwire|booba|kotik|orova|gorgona)$", re.I)
CTX = re.compile(r"\b(?:apt|threat (?:actor|group)s?|hack(?:er|ers|ing|ed)?|espionage|malware|ransomware|cyber\w*|backdoor|phishing|botnet|trojan|spyware|infostealer|stealer|c2|command[- ]and[- ]control|data breach|leak[- ]site|extortion|zero[- ]day|vulnerabilit\w+|cve-\d{4})\b", re.I)
RANSOM = re.compile(r"\b(?:ransom\w*|leak[- ]site|data leak|extortion|double[- ]extortion|encrypt(?:ed|s|ing)|victims?)\b", re.I)


def name_ok(typ, surface, text, cyber_feed=False):
    """The page's rule for a one-word name found in text (datalab_fidelity.js, AF.resolve): an actor or tool alias that is a single
    capitalised word needs cyber wording around it; a one-word leak-site brand needs cyber wording, and ransomware wording when the
    brand is also an everyday word (Pear, Aurora, Everest)."""
    ctx = cyber_feed or bool(CTX.search(text))
    if typ in ("ac", "mw") and re.match(r"^[A-Z][a-z]{2,11}$", surface) and not ctx: return False
    if typ == "rg" and not re.search(r"[\d\s]", surface):
        return bool(RANSOM.search(text)) if EVERYDAY.match(surface) else ctx
    return True


# ---------- de-duplication and publishers ----------
def dup_key(title, url=""):
    """Copies of one article count once. Keeps letters and digits of every script, so two alerts that differ only by a place name in Cyrillic stay two items."""
    t = _NONAL.sub(" ", unicodedata.normalize("NFKC", str(title or "")).lower()).strip()[:90]
    return t or str(url or "")


_SLD = {"co", "com", "org", "net", "gov", "ac", "edu", "or", "ne", "go"}


def pub(url):
    """The publisher of a link: its registrable domain ("news.bbc.co.uk" -> "bbc.co.uk"). Empty when there is no link."""
    m = re.match(r"^(?:https?://)?([^/?#:]+)", str(url or "").strip(), re.I)
    if not m or "." not in m.group(1): return ""
    h = re.sub(r"^www\d?\.", "", m.group(1).lower()).split(".")
    if len(h) <= 2: return ".".join(h)
    return ".".join(h[-3:] if (len(h[-1]) == 2 and h[-2] in _SLD) else h[-2:])


def fold(name):
    """Case- and punctuation-independent form of a free-text name, for merging "al-Qaeda" with "Al-Qaeda" and "MEDUSA" with "Medusa"."""
    s = _NONAL.sub(" ", unicodedata.normalize("NFKC", str(name or "")).casefold()).strip()
    return s[4:] if s.startswith("the ") else s


def week_of(d):
    """The Monday of the week a YYYY-MM-DD date falls in."""
    import datetime
    try: x = datetime.date(int(d[:4]), int(d[5:7]), int(d[8:10]))
    except Exception: return ""
    return (x - datetime.timedelta(days=x.weekday())).isoformat()


# ---------- association tests ----------
def chi1(x):
    """Upper tail of chi-squared with one degree of freedom: erfc(sqrt(x/2))."""
    return 1.0 if x <= 0 else math.erfc(math.sqrt(x / 2.0))


def g2(c, na, nb, n):
    """Signed log-likelihood ratio (G-squared) for a 2x2 table: c items name both, na and nb name each, n items in all.
    Returns (g2, lift, p). g2 is negative, and p is 1, when the pair appears together less often than chance."""
    if not n or na <= 0 or nb <= 0: return 0.0, 0.0, 1.0
    c = min(c, na, nb); n = max(n, na + nb - c)
    o = [c, na - c, nb - c, n - na - nb + c]; e = [na * nb / n, na * (n - nb) / n, (n - na) * nb / n, (n - na) * (n - nb) / n]
    g = max(0.0, 2 * sum(x * math.log(x / y) for x, y in zip(o, e) if x > 0 and y > 0))
    lift = c * n / (na * nb)
    return (g if lift >= 1 else -g), lift, (chi1(g) if lift >= 1 else 1.0)


def bh(ps):
    """Benjamini-Hochberg q-values for a list of p-values, in the same order."""
    m = len(ps); order = sorted(range(m), key=lambda i: ps[i]); q = [1.0] * m; prev = 1.0
    for rank in range(m, 0, -1):
        i = order[rank - 1]; prev = min(prev, ps[i] * m / rank); q[i] = prev
    return q


if __name__ == "__main__":
    import sys
    here = os.path.dirname(os.path.abspath(__file__)); R = Registry.load(here)
    for a in sys.argv[1:]:
        t, _, n = a.partition(":"); print(a, "->", R.key(t, n) if n else canon(a))
