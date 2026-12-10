# Security policy

Argos Sentinel is a free, open-source personal project (Apache-2.0). It is maintained by one person, so
please be patient and kind. It is a hobby project with no warranty and no service-level promises.

## Reporting a vulnerability

Please report security problems privately, not in a public issue.

- Use GitHub's private reporting: open the **Security** tab of this repository and choose
  **Report a vulnerability**.
- Include what you found, the file or page it affects, and the steps to reproduce it.
- Do not include real credentials, personal data, or anything you are not allowed to share.

You can expect an acknowledgement within about 7 days. Fixes are made on a best-effort basis, and
you will be credited in the fix unless you prefer not to be.

## What is in scope

- `server.py` and the local web server (path handling, the Refresh endpoint, headers)
- The static pages and scripts (cross-site scripting, unsafe handling of feed data, open redirects)
- The update scripts (unsafe parsing of downloaded data, unsafe file writes, credential leaks)
- The GitHub workflow in `ci/` and the setup scripts

## Out of scope

- Findings in the third-party data Argos displays. Feeds are untrusted, and Argos treats them that way.
- Reports about live threat data (for example, a CVE listed on a page). Those belong with the data's source.
- Denial of service against the local server on your own machine, social engineering, and automated
  scanner output with no working proof.

## Design notes that matter for safety

- The web server binds to `127.0.0.1` by default. Do not expose it to the internet.
- No accounts, no analytics and no tracking. Feed data is escaped before it is shown.
- Secrets (for example a free abuse.ch key) belong in `secrets.local.json`, which is git-ignored. The
  hourly job scans for secrets before it publishes.
- Network fetches use TLS verification and an honest User-Agent, and respect each source's fair-use limits.
  Argos never bypasses certificate checks.
- Ransomware leak-site data is published as counts only (aggregates), never victim details.

## Supported versions

Only the latest commit on `main` is supported.
