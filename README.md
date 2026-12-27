# Network Security Watch

<!-- TODAY:START -->
### Today's news: Sunday, Dec 27, 2026

Nothing new today. No new high or critical warnings for Cisco, Juniper or Palo Alto gear.

Last news before today: Thursday, Dec 17, 2026, 1 warning ([details](data/2026-12-17.md)).
Checked Dec 27, 2026, 6:42 AM Eastern. [Today's full report](data/2026-12-27.md).

_How to read this: **Severity** is the vendor's own rating (Critical is worst). **Attackers are already using it** means it is on CISA's Known Exploited list, so patch those first. **Vendor fix** opens the vendor's page with the fixed software versions._
<!-- TODAY:END -->

## Browse by day

<!-- DAYS:START -->
- [Today (Sun, Dec 27, 2026)](data/2026-12-27.md): nothing new
- [Yesterday (Sat, Dec 26, 2026)](data/2026-12-26.md): nothing new
- [Fri, Dec 25, 2026](data/2026-12-25.md): nothing new
- [Thu, Dec 24, 2026](data/2026-12-24.md): nothing new
- [Wed, Dec 23, 2026](data/2026-12-23.md): nothing new
- [Tue, Dec 22, 2026](data/2026-12-22.md): nothing new
- [Mon, Dec 21, 2026](data/2026-12-21.md): nothing new
- [Sun, Dec 20, 2026](data/2026-12-20.md): nothing new
- [Sat, Dec 19, 2026](data/2026-12-19.md): nothing new
- [Fri, Dec 18, 2026](data/2026-12-18.md): nothing new
- [Thu, Dec 17, 2026](data/2026-12-17.md): 1 warning, 1 already being attacked
- [Wed, Dec 16, 2026](data/2026-12-16.md): 2 warnings
- [Tue, Dec 15, 2026](data/2026-12-15.md): nothing new
- [Mon, Dec 14, 2026](data/2026-12-14.md): 2 warnings, 2 already being attacked

Older days: [all days](data/INDEX.md).
<!-- DAYS:END -->

## How to use this repo

**What it is:** every morning it checks Cisco, Juniper and Palo Alto Networks for new serious security warnings about their routers, switches and firewalls, and lists them here. You don't need to visit four websites.

**Where to look:**
1. **Today's news** at the top of this page: what came out today, in plain words.
2. **Browse by day**: click any day to see that day's report. Each report has links to the previous day and the next day.
3. **All warnings table** below: everything found so far in one table.
4. **[data/advisories.json](data/advisories.json)**: the same list as data, for scripts.

**What the words mean:**
- **Severity:** how bad the vendor says it is. Critical is the worst, then High. Lower ones are left out unless attackers are already using them.
- **Attackers are already using it / Exploited:** the flaw is on CISA's Known Exploited Vulnerabilities list, so real attacks have been seen. Fix these first.
- **Patch by:** the deadline CISA gives US government agencies. A good target for everyone else too.
- **Vendor fix:** opens the vendor's own page, which lists the fixed software versions.

**If your gear is listed:**
1. Open the **Vendor fix** link and check whether your software version is affected.
2. If it is, plan the upgrade. If it says "attackers are already using it", do it as soon as you can, or apply the vendor's workaround until you can.
3. Always go by the vendor's page, not this summary.

## All warnings

<!-- WATCH:START -->
_Last checked Dec 27, 2026, 6:42 AM Eastern. Date is the day each warning was added here (Eastern). Newest first, last 60 rows. Full list in [data/advisories.json](data/advisories.json)._

| Date | Vendor | Product | CVE | Severity | Exploited? | Fix |
|---|---|---|---|---|---|---|
| 2026-12-17 | Cisco | Cisco Secure Firewall Adaptive Security Appliance (ASA) Software, Cisco Secure Firewall Threat Defense (FTD) Software | CVE-2026-131524 | Critical (10.0) | **Yes** | [Vendor advisory (CISA due 2026-12-19)](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-asaftd-vpn-rce-r4rHZ4QV) |
| 2026-12-16 | Cisco | Cisco Secure Firewall Adaptive Security Appliance (ASA) Software, Cisco Secure Firewall Threat Defense (FTD) Software | CVE-2026-131524 | Critical (10.0) | No | [Vendor advisory](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-asaftd-vpn-rce-r4rHZ4QV) |
| 2026-12-16 | Cisco | Cisco Secure Firewall Adaptive Security Appliance (ASA) Software, Cisco Secure Firewall Threat Defense (FTD) Software | CVE-2026-131525 | High (7.4) | No | [Vendor advisory](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-asaftd-authbypass-h79qD82x) |
| 2026-12-14 | Palo Alto | Cloud NGFW, PAN-OS +more | CVE-2026-0342 | High (8.3) | **Yes** | [Vendor advisory (CISA due 2026-12-24)](https://security.paloaltonetworks.com/CVE-2026-0342) |
| 2026-12-14 | Cisco | Cisco Secure Email | CVE-2026-131530 | Medium (6.5) | **Yes** | [Vendor advisory (CISA due 2026-12-12)](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-esa-code-inj-8zUTerfW) |
<!-- WATCH:END -->

## How it works

- A GitHub Actions job is offered every hour from 6:23 AM to 5:23 PM Eastern (`.github/workflows/daily.yml`). GitHub sometimes starts scheduled jobs late or skips them, so the first one that starts does the day's work and the rest stop in seconds. A run that starts before 6 AM Eastern is a late one from the day before and does nothing. A daily morning start from outside GitHub (a manual-style run with `only_if_not_run_today`) makes sure the job runs even when GitHub's timer skips every slot.
- `scripts/watch.py` reads new CVE records published by each vendor's own security team (through the [NVD CVE API](https://nvd.nist.gov/developers/vulnerabilities)) and the [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) catalog.
- It keeps only High and Critical items, plus any Cisco, Juniper or Palo Alto flaw newly added to CISA's exploited list, whatever its age.
- It writes a dated report in `data/` every day, even when nothing new came out. All dates and times are US Eastern.
- Python standard library only. No API keys needed (an optional `NVD_API_KEY` secret makes it faster).

### Use the data in a script

```bash
curl -s https://raw.githubusercontent.com/sareek/network-security-watch/main/data/advisories.json \
  | jq '.[] | select(.exploited) | {cve, vendor, product, severity}'
```

### Run it yourself

```bash
python3 scripts/watch.py --days 3
python3 -m unittest discover -s tests
```
