# Adding more exchanges

Argos downloads US, Indian (NSE), Russian (Moscow Exchange), Chinese (Shanghai and Shenzhen) and Australian (ASX) lists automatically. Those endpoints are official but were written from documentation, so check the Markets page source line after the first run: a failed source is listed there and the drop-in route below always works. For any other exchange,
download its official "list of securities" file (CSV or .xlsx) from the exchange's own website,
drop it in this folder, and describe it in `sources.json` (copy `sources.example.json`).
Then run `python3 update_markets.py`. Column names must match the file's header row exactly.
Files you add are used as-is; Argos never invents rows. Typical official lists: HKEX "Full List of Securities",
TMX "TSX/TSXV issuers", JPX "List of TSE-listed Issues" (save the .xls as .xlsx first), LSE, Euronext, Deutsche Boerse, SIX, KRX.

BSE India: save the official 'Listed Securities' list from bseindia.com (Downloads), then add an entry in sources.json with suffix ".BO".
