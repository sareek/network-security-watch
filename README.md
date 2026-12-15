# Network Security Watch

A daily, filtered list of high-risk security advisories for network gear from **Cisco**, **Juniper** and **Palo Alto Networks**, with the ones already exploited in the wild flagged first.

**Problem:** network admins check several vendor sites by hand, so serious router and firewall flaws can go unpatched for days.
**Contribution:** one daily table of high and critical network gear advisories, cross-checked against CISA's Known Exploited Vulnerabilities (KEV) catalog.

## How it works

- A GitHub Actions job runs once a day (`.github/workflows/daily.yml`).
- `scripts/watch.py` pulls new CVE records published by each vendor's own security team (through the NVD CVE API) and the CISA KEV catalog.
- It keeps only **High** and **Critical** items, plus any Cisco, Juniper or Palo Alto CVE newly added to CISA KEV, whatever its age.
- It writes a dated file in `data/` every day, even when nothing new came out, updates the table below, and appends to `data/advisories.json` for other scripts to read.
- Python standard library only. No API keys needed (an optional `NVD_API_KEY` secret makes it faster).

## Latest advisories

<!-- WATCH:START -->
_Last run: 2026-12-15 (UTC). Newest first, last 60 rows. Full list in [data/advisories.json](data/advisories.json)._

| Date | Vendor | Product | CVE | Severity | Exploited? | Fix |
|---|---|---|---|---|---|---|
| 2026-12-15 | Palo Alto | An improper validation vulnerability in the SAML authenticat | CVE-2026-0342 | High (8.3) | **Yes** | [Vendor advisory (CISA due 2026-12-24)](https://security.paloaltonetworks.com/CVE-2026-0342) |
| 2026-12-15 | Cisco | A vulnerability in the Anti-Spam engine of Cisco AsyncOS Sof | CVE-2026-131530 | Medium (6.5) | **Yes** | [Vendor advisory (CISA due 2026-12-12)](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-esa-code-inj-8zUTerfW) |
<!-- WATCH:END -->

## Using the data

```bash
curl -s https://raw.githubusercontent.com/<owner>/<repo>/main/data/advisories.json \
  | jq '.[] | select(.exploited) | {cve, vendor, product, severity}'
```

Each row has: `cve`, `published`, `recorded`, `vendor`, `product`, `severity`, `score`, `exploited`, `summary`, `fix` (link to the vendor's advisory).

## Run it yourself

```bash
python3 scripts/watch.py --days 3
python3 -m unittest discover -s tests
```

Data comes from public sources: [NVD](https://nvd.nist.gov/developers/vulnerabilities) and [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog). Always confirm fixes in the vendor's own advisory before acting.
