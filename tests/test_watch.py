"""Offline tests: the network calls are replaced with sample records."""
import datetime as dt
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import watch  # noqa: E402

NOW = dt.datetime(2026, 12, 15, 12, 0, 0)


def cve(cve_id, cna, product, severity, score=9.0, version="cvssMetricV31", url=None, published="2026-12-14T17:00:00.000"):
    return {
        "cve": {
            "id": cve_id,
            "sourceIdentifier": cna,
            "published": published,
            "descriptions": [{"lang": "en", "value": f"{product}: test issue."}],
            "affected": [{"source": cna, "affectedData": [{"vendor": "x", "product": product}]}],
            "metrics": {version: [{"source": cna, "type": "Secondary",
                                   "cvssData": {"baseSeverity": severity, "baseScore": score}}]},
            "references": [{"url": url or "https://example.org/x"}],
        }
    }


NVD = {
    "psirt@cisco.com": [
        cve("CVE-2026-1001", "psirt@cisco.com", "Cisco IOS XE Software", "CRITICAL", 10.0,
            url="https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/x"),
        cve("CVE-2026-1002", "psirt@cisco.com", "Cisco Webex Meetings", "HIGH", 8.1),
        cve("CVE-2026-1003", "psirt@cisco.com", "Cisco ASA Software", "MEDIUM", 5.3),
    ],
    "sirt@juniper.net": [
        cve("CVE-2026-2001", "sirt@juniper.net", "Junos OS", "HIGH", 7.5, version="cvssMetricV40",
            url="https://supportportal.juniper.net/JSA100001"),
    ],
    "psirt@paloaltonetworks.com": [
        cve("CVE-2026-3001", "psirt@paloaltonetworks.com", "Checkov by Prisma Cloud", "CRITICAL"),
    ],
}
LOOKUP = {
    "CVE-2024-3400": cve("CVE-2024-3400", "psirt@paloaltonetworks.com", "PAN-OS", "CRITICAL", 10.0,
                         version="cvssMetricV40", url="https://security.paloaltonetworks.com/CVE-2024-3400",
                         published="2024-04-12T08:15:00.000"),
}
KEV = {"vulnerabilities": [
    {"cveID": "CVE-2026-1001", "vendorProject": "Cisco", "product": "IOS XE", "dateAdded": "2026-12-14", "dueDate": "2027-01-04"},
    {"cveID": "CVE-2024-3400", "vendorProject": "Palo Alto Networks", "product": "PAN-OS", "dateAdded": "2026-12-13", "dueDate": "2027-01-03"},
    {"cveID": "CVE-2020-0001", "vendorProject": "Microsoft", "product": "Windows", "dateAdded": "2026-12-14", "dueDate": "2027-01-04"},
]}


def fake_fetch(url, params=None, retries=3):
    if url == watch.KEV_URL:
        return KEV
    if "cveId" in params:
        item = LOOKUP.get(params["cveId"])
        return {"vulnerabilities": [item] if item else []}
    items = NVD[params["sourceIdentifier"]]
    return {"vulnerabilities": items, "resultsPerPage": len(items), "totalResults": len(items)}


class WatchTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "README.md").write_text(f"# x\n\n{watch.README_START}\nold\n{watch.README_END}\n")
        patches = [mock.patch.object(watch, "fetch_json", side_effect=fake_fetch),
                   mock.patch.object(watch, "nvd_pause", lambda: None)]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def tearDown(self):
        self.tmp.cleanup()

    def rows(self):
        return json.loads((self.root / "data" / "advisories.json").read_text())

    def test_filters_flags_and_orders(self):
        self.assertEqual(watch.run(self.root, NOW, 3), 0)
        rows = self.rows()
        self.assertEqual([r["cve"] for r in rows], ["CVE-2026-1001", "CVE-2024-3400", "CVE-2026-2001"])
        self.assertTrue(rows[0]["exploited"] and rows[1]["exploited"])
        self.assertFalse(rows[2]["exploited"])
        self.assertEqual(rows[0]["fix"], "https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/x")
        self.assertEqual(rows[2]["severity"], "HIGH")
        daily = (self.root / "data" / "2026-12-15.md").read_text()
        self.assertIn("3 new high or critical advisories", daily)
        self.assertIn("2 already exploited", daily)
        readme = (self.root / "README.md").read_text()
        self.assertIn("| 2026-12-15 | Palo Alto | PAN-OS | CVE-2024-3400 | Critical (10.0) | **Yes** |", readme)
        self.assertNotIn("old", readme)

    def test_second_run_same_data_is_quiet_but_still_writes(self):
        watch.run(self.root, NOW, 3)
        watch.run(self.root, NOW + dt.timedelta(days=1), 3)
        self.assertEqual(len(self.rows()), 3)
        daily = (self.root / "data" / "2026-12-16.md").read_text()
        self.assertIn("No new high or critical advisories", daily)

    def test_later_kev_addition_is_recorded_again(self):
        watch.run(self.root, NOW, 3)
        KEV["vulnerabilities"].append({"cveID": "CVE-2026-2001", "vendorProject": "Juniper",
                                       "product": "Junos OS", "dateAdded": "2026-12-16", "dueDate": "2027-01-06"})
        LOOKUP["CVE-2026-2001"] = NVD["sirt@juniper.net"][0]
        try:
            watch.run(self.root, NOW + dt.timedelta(days=1), 3)
        finally:
            KEV["vulnerabilities"].pop()
            LOOKUP.pop("CVE-2026-2001")
        rows = [r for r in self.rows() if r["cve"] == "CVE-2026-2001"]
        self.assertEqual([r["exploited"] for r in rows], [False, True])

    def test_source_failure_is_reported(self):
        def broken(url, params=None, retries=3):
            if params and params.get("sourceIdentifier") == "sirt@juniper.net":
                raise RuntimeError("timed out")
            return fake_fetch(url, params)
        with mock.patch.object(watch, "fetch_json", side_effect=broken):
            self.assertEqual(watch.run(self.root, NOW, 3), 0)
        daily = (self.root / "data" / "2026-12-15.md").read_text()
        self.assertIn("Juniper advisories could not be read", daily)
        self.assertNotIn("CVE-2026-2001", daily)


if __name__ == "__main__":
    unittest.main()
