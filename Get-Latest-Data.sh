#!/bin/sh
# Download the newest hourly data built by GitHub (no refresh needed on your side).
cd "$(dirname "$0")"
exec python3 fetch_data.py
