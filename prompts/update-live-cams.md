# Prompt: refresh or extend the live cameras

> Run `python3 update_traffic_cams.py` (internet needed) and confirm `traffic_cams.json` updated. Open the Live cams page and check the counts, the state filter and that "Live only" hides stale and dead feeds. If the API returns 402/403/429, stop and report; do not retry around it.
> To add a state or region, check the API documentation at https://bzsasson.github.io/traffic-camera-sources/api.html for its current parameters first. Never embed or hot-link camera images: link to the agency page with its attribution. Do not scrape opencctv.org.
