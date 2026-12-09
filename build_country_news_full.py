#!/usr/bin/env python3
"""Extracts the per-country news archive embedded in country-news.html into country_news_full.json so the map's country dossier can list the news itself.
Item: [date, category code, source domain, headline, url (no scheme)]. Dates only: the archive does not carry a time of day."""
import re, base64, zlib, json, datetime
s = open("country-news.html", encoding="utf-8").read()
m = re.search(r'"([A-Za-z0-9+/=]{3000,})"', s)
d = json.loads(zlib.decompress(base64.b64decode(m.group(1) + "=="), -15))
cats = [c[0] for c in d["cats"]]; src = d["src"]; asof = datetime.date.fromisoformat(d["asof"])
AL = {"RU":"russian russians kremlin moscow putin","UA":"ukrainian ukrainians kyiv kiev zelensky zelenskyy","US":"american americans washington pentagon white house trump u.s.","CN":"chinese beijing xi jinping pla taiwan strait","IR":"iranian iranians tehran","IL":"israeli israelis jerusalem tel aviv netanyahu idf","PS":"palestinian palestinians gaza hamas west bank","GB":"british britain uk london england scottish","FR":"french paris macron","DE":"german germans berlin bundeswehr","IN":"indian indians delhi modi","PK":"pakistani pakistanis islamabad","KP":"north korean pyongyang kim jong","KR":"south korean seoul","JP":"japanese tokyo","TR":"turkish turkiye turkey ankara erdogan","SA":"saudi riyadh","SY":"syrian syrians damascus","IQ":"iraqi iraqis baghdad","AF":"afghan afghans kabul taliban","YE":"yemeni houthi houthis sanaa","LB":"lebanese beirut hezbollah","SD":"sudanese khartoum rsf","ET":"ethiopian addis ababa","NG":"nigerian nigerians abuja lagos","ZA":"south african pretoria","EG":"egyptian egyptians cairo","LY":"libyan libya tripoli","MX":"mexican mexicans cartel","BR":"brazilian brazilians brasilia","VE":"venezuelan venezuelans caracas maduro","CU":"cuban havana","CO":"colombian bogota","AR":"argentine argentinian buenos aires","PH":"philippine filipino manila","ID":"indonesian jakarta","MM":"myanmar burmese junta","TH":"thai bangkok","VN":"vietnamese hanoi","AU":"australian canberra","CA":"canadian ottawa","IT":"italian rome","ES":"spanish madrid","PL":"polish warsaw","NL":"dutch netherlands amsterdam","SE":"swedish stockholm","NO":"norwegian oslo","FI":"finnish helsinki","BY":"belarusian belarusians minsk lukashenko","GE":"georgian tbilisi","AM":"armenian yerevan","AZ":"azerbaijani baku","KZ":"kazakh astana","TW":"taiwanese taipei","HK":"hong kong","SO":"somali mogadishu al-shabaab","CD":"congolese kinshasa m23","HT":"haitian port-au-prince","CF":"central african","ML":"malian bamako","BF":"burkinabe ouagadougou","NE":"nigerien niamey","ER":"eritrean asmara","QA":"qatari doha","AE":"emirati dubai abu dhabi uae","JO":"jordanian amman","KW":"kuwaiti","OM":"omani muscat","BD":"bangladeshi dhaka","LK":"sri lankan colombo","NP":"nepali kathmandu","CH":"swiss","AT":"austrian vienna","BE":"belgian brussels","GR":"greek athens","RO":"romanian bucharest","HU":"hungarian budapest orban","CZ":"czech prague","RS":"serbian belgrade","IE":"irish dublin"}
NOISE = re.compile(r"\b(netflix|movie|film|box office|album|concert|recipe|celebrity|fashion|horoscope|football|soccer|nba|nfl|mlb|nhl|wwe|golf|tennis|cricket|rugby|motogp|formula 1|f1|grammy|oscar|series|season \d|trailer|obituary|dies at|mayor)\b", re.I)
def alias_rx(iso, name):
    words = {name.lower()} | set(AL.get(iso, "").split(" ")) if False else None
    toks = [name.lower()] + [a for a in re.split(r"\s{1}", AL.get(iso, "")) if a]
    # multi-word aliases were split on spaces above; rebuild them as phrases from the dictionary text
    ph = {name.lower()}
    for chunk in AL.get(iso, "").split():
        ph.add(chunk)
    for k in ("white house","tel aviv","west bank","abu dhabi","buenos aires","addis ababa","north korean","south korean","south african","central african","sri lankan","hong kong","kim jong","xi jinping","taiwan strait","port-au-prince"):
        if k in AL.get(iso, ""): ph.add(k)
    return re.compile(r"(?<![a-z])(" + "|".join(re.escape(x) for x in sorted(ph, key=len, reverse=True)) + r")(?![a-z])", re.I)
out = {"asof": d["asof"], "cats": d["cats"], "cc": {}}
for k, v in d["cc"].items():
    its = []
    for x in v["it"]:
        try:
            its.append([(asof - datetime.timedelta(days=x[0])).isoformat(), cats[x[1]], src[x[2]], x[3][:200], x[4]])
        except Exception: pass
    rx = alias_rx(k, v["n"])
    for a in its: a.append(1 if (rx.search(a[3]) and not NOISE.search(a[3])) else 0)
    its.sort(key=lambda a: a[0], reverse=True)
    out["cc"][k] = {"n": v["n"], "tot": v["tot"], "it": its}
json.dump(out, open("country_news_full.json", "w", encoding="utf-8"), ensure_ascii=False, separators=(",", ":"))
print("country news: %d countries, %d items, %d relevant" % (len(out["cc"]), sum(len(v["it"]) for v in out["cc"].values()), sum(a[5] for v in out["cc"].values() for a in v["it"])))
