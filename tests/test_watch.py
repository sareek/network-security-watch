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
        (self.root / "README.md").write_text(
            f"# x\n\n{watch.TODAY_START}\nold\n{watch.TODAY_END}\n\n{watch.DAYS_START}\nold\n{watch.DAYS_END}\n\n"
            f"{watch.README_START}\nold\n{watch.README_END}\n")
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

    def test_dates_are_eastern(self):
        # 03:30 UTC on Dec 16 is still Dec 15 in New York.
        watch.run(self.root, dt.datetime(2026, 12, 16, 3, 30), 3)
        self.assertTrue((self.root / "data" / "2026-12-15.md").exists())
        self.assertEqual({r["recorded"] for r in self.rows()}, {"2026-12-15"})
        self.assertIn("10:30 PM Eastern", (self.root / "README.md").read_text())

    def test_readme_today_block_and_navigation(self):
        watch.run(self.root, NOW, 3)
        watch.run(self.root, NOW + dt.timedelta(days=1), 3)
        readme = (self.root / "README.md").read_text()
        top = readme.split(watch.TODAY_END)[0]
        self.assertIn("Today's news: Wednesday, Dec 16, 2026", top)
        self.assertIn("Nothing new today", top)
        self.assertIn("Last news before today: Tuesday, Dec 15, 2026, 3 warnings", top)
        self.assertIn("- [Today (Wed, Dec 16, 2026)](data/2026-12-16.md): nothing new", readme)
        self.assertIn("- [Yesterday (Tue, Dec 15, 2026)](data/2026-12-15.md): 3 warnings, 2 already being attacked", readme)
        self.assertNotIn("old", readme)
        older = (self.root / "data" / "2026-12-15.md").read_text()
        self.assertIn("[Next day: Dec 16, 2026](2026-12-16.md)", older)
        self.assertIn("[Back to today's news](../README.md)", older)
        newer = (self.root / "data" / "2026-12-16.md").read_text()
        self.assertIn("[Previous day: Dec 15, 2026](2026-12-15.md)", newer)
        self.assertNotIn("Next day", newer)
        self.assertIn("(2026-12-15.md)", (self.root / "data" / "INDEX.md").read_text())

    def test_same_day_rerun_keeps_morning_items(self):
        watch.run(self.root, NOW, 3)
        watch.run(self.root, NOW + dt.timedelta(hours=5), 3)
        daily = (self.root / "data" / "2026-12-15.md").read_text()
        self.assertIn("3 new high or critical advisories", daily)
        self.assertIn("PAN-OS", (self.root / "README.md").read_text().split(watch.TODAY_END)[0])

    def assert_scheduled_skips(self, when):
        before = (self.root / "README.md").read_text()
        days_before = sorted(p.name for p in (self.root / "data").glob("*.md")) if (self.root / "data").exists() else []
        with mock.patch.object(watch, "fetch_json", side_effect=AssertionError("should not fetch")):
            self.assertEqual(watch.run(self.root, when, 3, scheduled=True), 0)
        self.assertEqual(before, (self.root / "README.md").read_text())
        days_after = sorted(p.name for p in (self.root / "data").glob("*.md")) if (self.root / "data").exists() else []
        self.assertEqual(days_before, days_after)

    def test_later_hourly_slots_skip_after_morning_run(self):
        watch.run(self.root, NOW, 3, scheduled=True)  # 7:00 AM Eastern, does the work
        self.assertTrue((self.root / "data" / "2026-12-15.md").exists())
        self.assert_scheduled_skips(NOW + dt.timedelta(hours=1))
        self.assert_scheduled_skips(NOW + dt.timedelta(hours=10))

    def test_late_run_after_midnight_does_not_open_next_day(self):
        watch.run(self.root, NOW, 3)
        # 1:00 AM Eastern on Dec 16: a run that GitHub started many hours late.
        self.assert_scheduled_skips(dt.datetime(2026, 12, 16, 6, 0))
        self.assertFalse((self.root / "data" / "2026-12-16.md").exists())

    def test_overnight_run_does_not_block_the_morning_run(self):
        watch.run(self.root, dt.datetime(2026, 12, 16, 6, 0), 3)  # manual run at 1 AM Eastern
        watch.run(self.root, dt.datetime(2026, 12, 16, 12, 23), 3, scheduled=True)
        state = json.loads((self.root / "data" / "state.json").read_text())
        self.assertEqual(state["last_run"], "2026-12-16T12:23:00Z")

    def test_manual_run_always_works(self):
        watch.run(self.root, NOW, 3)
        watch.run(self.root, NOW + dt.timedelta(hours=1), 3)
        state = json.loads((self.root / "data" / "state.json").read_text())
        self.assertEqual(state["last_run"], "2026-12-15T13:00:00Z")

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
