# Prompt: update trade data

> Rebuild `trade.json` from the World Bank WITS API (free, no key) for the latest year with data.
> Format: `{"y":YEAR,"u":"US$ billion","c":{ISO3:[lat,lon,"Name"]},"x":{ISO3:{"t":TOTAL_EXPORTS_BILLIONS,"p":[[PARTNER_ISO3,VALUE_BILLIONS],...top 9 partners]}}}`.
> Use total goods exports (indicator XPRT-TRD-VL, values arrive in US$ thousand: divide by 1,000,000).
> Keep the existing country list unless you can verify new ones; keep each country's lat/lon from the current file. Skip reporters the API returns no data for and list them in your summary. Never guess a number.
> Then run `python3 build_news.py` and open the Trade page to check it draws.
