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
_Nothing recorded yet._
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
