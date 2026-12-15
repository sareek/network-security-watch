#!/usr/bin/env python3
"""Daily network security watch.

Collects new high and critical security advisories for Cisco, Juniper and
Palo Alto Networks gear, flags the ones on CISA's Known Exploited
Vulnerabilities (KEV) catalog, and writes:

  data/YYYY-MM-DD.md       one file per day, even on a quiet day
  data/advisories.json     every row recorded so far, for other scripts
  data/state.json          which CVEs were already recorded
  README.md                running table between the WATCH markers

Sources:
  * NVD CVE API 2.0, filtered by each vendor's own CNA id, so the record,
    severity and advisory link are the vendor's own.
  * CISA KEV catalog (official JSON feed).

Standard library only, so the GitHub Action needs no installs.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

# Each vendor's CVE Numbering Authority id in NVD, its name in the KEV
# catalog, the domains its own advisories live on, and products that are not
# network gear (cloud code scanners, meeting apps) which we skip.
VENDORS = {
    "Cisco": {
        "cna": "psirt@cisco.com",
        "kev": "Cisco",
        "domains": ("cisco.com",),
        "skip": re.compile(r"webex|jabber|duo|appdynamics|splunk|thousandeyes", re.I),
    },
    "Juniper": {
        "cna": "sirt@juniper.net",
        "kev": "Juniper",
        "domains": ("juniper.net",),
        "skip": None,
    },
    "Palo Alto": {
        "cna": "psirt@paloaltonetworks.com",
        "kev": "Palo Alto Networks",
        "domains": ("paloaltonetworks.com",),
        "skip": re.compile(r"checkov|cortex|prisma cloud", re.I),
    },
}

KEEP_SEVERITIES = {"CRITICAL", "HIGH"}
SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "": 4}
README_START = "<!-- WATCH:START -->"
README_END = "<!-- WATCH:END -->"
README_ROWS = 60
USER_AGENT = "network-security-watch/1.0 (+https://github.com)"


# --------------------------------------------------------------------------
# HTTP


def fetch_json(url: str, params: dict | None = None, retries: int = 3) -> dict:
    if params:
        url = f"{url}?{urllib.parse.urlencode(params, safe=':@')}"
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if "nvd.nist.gov" in url and os.environ.get("NVD_API_KEY"):
        headers["apiKey"] = os.environ["NVD_API_KEY"]
    last_err: Exception | None = None
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=60) as resp:
                return json.load(resp)
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as err:
            last_err = err
            time.sleep(10 * (attempt + 1))
    raise RuntimeError(f"{url}: {last_err}")


def nvd_pause() -> None:
    # Without a key NVD allows 5 requests per 30 seconds.
    time.sleep(1 if os.environ.get("NVD_API_KEY") else 7)


# --------------------------------------------------------------------------
# Parsing NVD records


def severity_of(cve: dict) -> tuple[str, float | None]:
    """Highest CVSS version present, preferring the vendor's own score."""
    metrics = cve.get("metrics", {})
    source = cve.get("sourceIdentifier")
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        entries = metrics.get(key) or []
        if not entries:
            continue
        entries = sorted(entries, key=lambda m: m.get("source") != source)
        data = entries[0].get("cvssData", {})
        sev = (data.get("baseSeverity") or entries[0].get("baseSeverity") or "").upper()
        if sev:
            return sev, data.get("baseScore")
    return "", None


def product_of(cve: dict) -> str:
    names: list[str] = []
    # NVD nests the vendor's list as affected[].affectedData[].product.
    for block in cve.get("affected") or []:
        items = (block or {}).get("affectedData") or [block]
        for item in items:
            name = (item or {}).get("product")
            if name and name not in names:
                names.append(name)
    if names:
        return ", ".join(names[:2]) + (" +more" if len(names) > 2 else "")
    # Fall back to the start of the description, e.g. "Junos OS: ..."
    for d in cve.get("descriptions", []):
        if d.get("lang") == "en":
            head = re.split(r"[:.]", d.get("value", ""), maxsplit=1)[0]
            return head[:60].strip()
    return "Unknown"


def advisory_link(cve: dict, domains: tuple[str, ...]) -> str:
    refs = cve.get("references", [])
    for ref in refs:
        host = urllib.parse.urlparse(ref.get("url", "")).hostname or ""
        if any(host == d or host.endswith("." + d) for d in domains):
            return ref["url"]
    return f"https://nvd.nist.gov/vuln/detail/{cve.get('id')}"


def summary_of(cve: dict) -> str:
    for d in cve.get("descriptions", []):
        if d.get("lang") == "en":
            text = " ".join(d.get("value", "").split())
            return text if len(text) <= 240 else text[:237] + "..."
    return ""


def to_row(cve: dict, vendor: str) -> dict:
    sev, score = severity_of(cve)
    return {
        "cve": cve["id"],
        "published": (cve.get("published") or "")[:10],
        "vendor": vendor,
        "product": product_of(cve),
        "severity": sev,
        "score": score,
        "exploited": False,
        "summary": summary_of(cve),
        "fix": advisory_link(cve, VENDORS[vendor]["domains"]),
    }


# --------------------------------------------------------------------------
# Collecting


def collect_vendor(vendor: str, start: dt.datetime, end: dt.datetime) -> list[dict]:
    cfg = VENDORS[vendor]
    rows: list[dict] = []
    index = 0
    while True:
        data = fetch_json(
            NVD_URL,
            {
                "sourceIdentifier": cfg["cna"],
                "pubStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000"),
                "pubEndDate": end.strftime("%Y-%m-%dT%H:%M:%S.000"),
                "startIndex": index,
                "resultsPerPage": 200,
            },
        )
        for item in data.get("vulnerabilities", []):
            row = to_row(item["cve"], vendor)
            if row["severity"] not in KEEP_SEVERITIES:
                continue
            if cfg["skip"] and cfg["skip"].search(row["product"]):
                continue
            rows.append(row)
        index += data.get("resultsPerPage", 0)
        if not data.get("resultsPerPage") or index >= data.get("totalResults", 0):
            return rows
        nvd_pause()


def kev_vendor(vendor_project: str) -> str | None:
    for name, cfg in VENDORS.items():
        if vendor_project.strip().lower() == cfg["kev"].lower():
            return name
    return None


def lookup_cve(cve_id: str, vendor: str) -> dict | None:
    data = fetch_json(NVD_URL, {"cveId": cve_id})
    vulns = data.get("vulnerabilities", [])
    return to_row(vulns[0]["cve"], vendor) if vulns else None


# --------------------------------------------------------------------------
# Writing


def sort_key(row: dict):
    return (not row["exploited"], SEVERITY_ORDER.get(row["severity"], 9), row["vendor"], row["cve"])


def fix_cell(row: dict) -> str:
    label = "Vendor advisory" if "nvd.nist.gov" not in row["fix"] else "NVD entry"
    if row.get("kev_due"):
        label += f" (CISA due {row['kev_due']})"
    return f"[{label}]({row['fix']})"


def table(rows: list[dict], date_key: str) -> str:
    lines = [
        "| Date | Vendor | Product | CVE | Severity | Exploited? | Fix |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        sev = r["severity"].title() or "Not rated"
        if r.get("score") is not None:
            sev += f" ({r['score']})"
        exploited = "**Yes**" if r["exploited"] else "No"
        product = r["product"].replace("|", "/")
        lines.append(
            f"| {r[date_key]} | {r['vendor']} | {product} | {r['cve']} | {sev} | {exploited} | {fix_cell(r)} |"
        )
    return "\n".join(lines)


def daily_markdown(day: str, rows: list[dict], errors: list[str], window_days: int) -> str:
    out = [f"# Network security watch: {day}", ""]
    if rows:
        exploited = sum(r["exploited"] for r in rows)
        out.append(
            f"{len(rows)} new high or critical advisories for Cisco, Juniper and Palo Alto gear"
            + (f", {exploited} already exploited in the wild (CISA KEV)." if exploited else ".")
        )
        out += ["", table(rows, "published"), "", "## Details", ""]
        for r in rows:
            flag = " **Exploited in the wild.**" if r["exploited"] else ""
            out.append(f"- **{r['cve']}** ({r['vendor']}, {r['product']}):{flag} {r['summary']}")
    else:
        out.append(
            "No new high or critical advisories for Cisco, Juniper or Palo Alto gear "
            f"in the last {window_days} days that were not already listed, and no new "
            "CISA KEV entries for these vendors."
        )
    out += ["", "## Sources checked", ""]
    out.append("- NVD CVE API, records published by each vendor's own security team")
    out.append("- CISA Known Exploited Vulnerabilities catalog")
    if errors:
        out += ["", "## Problems this run", ""]
        out += [f"- {e}" for e in errors]
        out.append("")
        out.append("Items from a source that failed will be picked up on the next run.")
    return "\n".join(out) + "\n"


def update_readme(readme: Path, all_rows: list[dict], day: str) -> None:
    text = readme.read_text()
    recent = sorted(all_rows, key=lambda r: (r["recorded"], r["published"]), reverse=True)[:README_ROWS]
    body = [f"_Last run: {day} (UTC). Newest first, last {README_ROWS} rows. "
            "Full list in [data/advisories.json](data/advisories.json)._", ""]
    body.append(table(recent, "recorded") if recent else "_Nothing recorded yet._")
    block = f"{README_START}\n" + "\n".join(body) + f"\n{README_END}"
    pattern = re.compile(re.escape(README_START) + r".*?" + re.escape(README_END), re.S)
    readme.write_text(pattern.sub(lambda _: block, text) if pattern.search(text) else text + "\n" + block + "\n")


# --------------------------------------------------------------------------


def run(root: Path, now: dt.datetime, window_days: int) -> int:
    data_dir = root / "data"
    data_dir.mkdir(exist_ok=True)
    state_path = data_dir / "state.json"
    all_path = data_dir / "advisories.json"
    state = json.loads(state_path.read_text()) if state_path.exists() else {"seen": {}}
    all_rows = json.loads(all_path.read_text()) if all_path.exists() else []
    seen: dict = state["seen"]
    day = now.strftime("%Y-%m-%d")
    start = now - dt.timedelta(days=window_days)
    errors: list[str] = []

    # 1. CISA KEV: which CVEs are known to be exploited.
    kev: dict[str, dict] = {}
    try:
        for v in fetch_json(KEV_URL).get("vulnerabilities", []):
            kev[v["cveID"]] = v
    except Exception as err:  # noqa: BLE001
        errors.append(f"CISA KEV catalog could not be read: {err}")

    # 2. New vendor advisories.
    found: dict[str, dict] = {}
    for vendor in VENDORS:
        try:
            for row in collect_vendor(vendor, start, now):
                found[row["cve"]] = row
        except Exception as err:  # noqa: BLE001
            errors.append(f"{vendor} advisories could not be read from NVD: {err}")
        nvd_pause()

    # 3. Vendor CVEs newly added to KEV (any age, any severity: exploited matters).
    for cve_id, v in kev.items():
        vendor = kev_vendor(v.get("vendorProject", ""))
        if not vendor or v.get("dateAdded", "") < start.strftime("%Y-%m-%d"):
            continue
        if seen.get(cve_id, {}).get("exploited") or cve_id in found:
            continue
        try:
            row = lookup_cve(cve_id, vendor)
            nvd_pause()
        except Exception as err:  # noqa: BLE001
            errors.append(f"Details for {cve_id} could not be read from NVD: {err}")
            row = None
        if row is None:
            row = {
                "cve": cve_id, "published": v.get("dateAdded", ""), "vendor": vendor,
                "product": v.get("product", "Unknown"), "severity": "", "score": None,
                "exploited": True, "summary": v.get("shortDescription", ""),
                "fix": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            }
        found[cve_id] = row

    # 4. Flag exploited, drop what was already recorded the same way.
    new_rows: list[dict] = []
    for cve_id, row in found.items():
        if cve_id in kev:
            row["exploited"] = True
            row["kev_due"] = kev[cve_id].get("dueDate")
        prior = seen.get(cve_id)
        if prior and (prior.get("exploited") or not row["exploited"]):
            continue
        if prior:
            row["summary"] = "Newly added to CISA's exploited list. " + row["summary"]
        row["recorded"] = day
        new_rows.append(row)
        seen[cve_id] = {"recorded": day, "exploited": row["exploited"]}

    new_rows.sort(key=sort_key)
    all_rows.extend(new_rows)

    (data_dir / f"{day}.md").write_text(daily_markdown(day, new_rows, errors, window_days))
    all_path.write_text(json.dumps(all_rows, indent=2) + "\n")
    state["last_run"] = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    state_path.write_text(json.dumps(state, indent=2, sort_keys=True) + "\n")
    update_readme(root / "README.md", all_rows, day)

    print(f"{day}: {len(new_rows)} new rows, {len(errors)} source problems")
    for e in errors:
        print(f"  problem: {e}", file=sys.stderr)
    # Fail the run only if every source failed, so a bad day is visible in Actions.
    return 1 if len(errors) >= len(VENDORS) + 1 else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", default=Path(__file__).resolve().parent.parent, type=Path)
    parser.add_argument("--days", type=int, default=3, help="look-back window in days")
    args = parser.parse_args()
    now = dt.datetime.now(dt.timezone.utc).replace(tzinfo=None, microsecond=0)
    return run(args.root, now, args.days)


if __name__ == "__main__":
    sys.exit(main())
