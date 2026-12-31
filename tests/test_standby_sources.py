from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

from scripts import standby_sources as standby

NOW = datetime(2026, 12, 31, 0, 35, tzinfo=timezone.utc)


def alerts():
    return {"type": "FeatureCollection", "updated": NOW.isoformat(), "features": [
        {"type": "Feature", "properties": {
            "id": "demo-test", "status": "Actual", "messageType": "Alert",
            "affectedZones": ["https://api.weather.gov/zones/forecast/MOZ096"],
            "sent": (NOW - timedelta(hours=1)).isoformat(),
            "expires": (NOW + timedelta(hours=1)).isoformat()}}]}


def inventory(sat):
    _, prefix, hour = standby._query(NOW, sat)
    tag = hour.strftime("%Y%j%H")
    return (f'<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
            f'<Name>noaa-goes{sat}</Name><Prefix>{prefix}</Prefix><KeyCount>1</KeyCount>'
            f'<IsTruncated>false</IsTruncated><Contents><Key>{prefix}{tag}00200_e{tag}09500_c{tag}09580.nc'
            '</Key><Size>48120000</Size></Contents></ListBucketResult>').encode()


def read(url):
    if url == standby.NWS:
        return json.dumps(alerts()).encode()
    if url.startswith(standby.STATIONS):
        site = url.split("/")[-1].split(".")[0]
        return f"2026/12/31 00:15\n{site} 310015Z AUTO 14005KT 10SM CLR M02/M06 A3000 RMK AO2".encode()
    if url == standby.usgs.URL:
        return json.dumps({"type": "FeatureCollection", "features": [],
                           "metadata": {"generated": int(NOW.timestamp() * 1000), "status": 200,
                                        "count": 0}}).encode()
    for sat in (18, 19):
        if url == standby._query(NOW, sat)[0]:
            return inventory(sat)
    raise AssertionError("unexpected endpoint")


class StandbySources(unittest.TestCase):
    def test_context_only_redacted_and_fixture_isolated(self):
        doc = standby.collect(NOW, fetch=read)
        self.assertEqual(doc["status"], "context_retrieved")
        self.assertEqual(doc["mode"], "fixture")
        self.assertFalse(doc["coverage_complete"])
        self.assertFalse(doc["public_release_approved"])
        self.assertNotIn("demo-test", json.dumps(doc))
        for item in doc["sources"].values():
            self.assertEqual(item["mode"], "fixture")
            self.assertFalse(item["publication_approved"])
            self.assertEqual(item["sha256"], sha256(read(item["attempts"][0]["url"])).hexdigest())
        self.assertEqual(doc["sources"]["usgs_quakes"]["record_count"], 0)
        self.assertEqual(doc["sources"]["goes_inventory"]["window_start"], "2026-12-30T23:00:00+00:00")

    def test_failure_isolation_and_approved_alternate(self):
        def failed(url):
            if "goes19" in url:
                raise HTTPError(url, 500, "sensitive", {}, None)
            return read(url)
        doc = standby.collect(NOW, fetch=failed)
        self.assertEqual(doc["status"], "partial")
        self.assertEqual(doc["coverage_gaps"], ["goes19"])
        g = doc["sources"]["goes_inventory"]
        self.assertEqual(g["route"], "goes18")
        self.assertEqual([a["status"] for a in g["attempts"]], ["failed", "retrieved"])
        self.assertEqual(g["attempts"][0]["http_status"], 500)
        self.assertNotIn("sensitive", json.dumps(doc))

    def test_station_alternate_and_rejected_data(self):
        def read_station(url):
            if url == standby.NWS or url.endswith("KBBG.TXT"):
                raise TimeoutError()
            return read(url)
        doc = standby.collect(NOW, fetch=read_station)
        self.assertEqual(doc["coverage_gaps"], ["weather_mo", "kbbg"])
        station = doc["sources"]["weather_station"]
        self.assertEqual(station["temperature_c"], -2)
        self.assertEqual(station["route"], "KSGF")
        data = read(standby.STATIONS + "KBBG.TXT")
        for bad in (data.replace(b"310015Z", b"310016Z"), data.replace(b"KBBG", b"KSGF"),
                    data.replace(b"2026", b"2025"), data.replace(b"M02", b"99")):
            with self.assertRaises(ValueError):
                standby._station(bad, NOW, "KBBG")

    def test_failed_all_denials_or_provider_hold(self):
        for code, headers in ((401, {}), (403, {}), (429, {}), (503, {"Retry-After": "30"})):
            def denied(url):
                raise HTTPError(url, code, "", headers, None)
            doc = standby.collect(NOW, fetch=denied)
            self.assertEqual(doc["status"], "unavailable")
            self.assertIn("kbbg", doc["coverage_gaps"])
            for receipt in doc["sources"].values():
                self.assertIsNone(receipt["record_count"])
                self.assertEqual(len(receipt["attempts"]), 1)
                self.assertEqual(receipt["attempts"][0]["http_status"], code)

    def test_gate_does_not_trust_a_missing_primary_gap_or_mismatched_attempt(self):
        from scripts.recovery_watch import check
        def unavailable(url):
            if "goes19" in url or "KBBG" in url:
                raise TimeoutError()
            return read(url)
        # Keep these simulated records in the unit test only.
        with patch.object(standby, "_read", side_effect=unavailable):
            doc = standby.collect(NOW)
        doc["coverage_gaps"] = []
        envelope = dict(start=NOW.isoformat(), end=NOW.isoformat(), requests=6, receipt=doc)
        self.assertEqual(check("standby", envelope, NOW)["gaps"], ["goes19", "kbbg"])
        doc["sources"]["weather_station"]["route"] = "KBBG"
        doc["sources"]["goes_inventory"]["attempts"][-1]["status"] = "failed"
        self.assertEqual(check("standby", envelope, NOW)["gaps"],
                         ["goes19", "goes_inventory", "kbbg", "weather_station"])

    def test_invalid_alerts_never_claim_success(self):
        for key, bad in [("status", "Test"), ("messageType", "Cancel"), ("affectedZones", []),
                         ("sent", NOW.replace(tzinfo=None).isoformat()), ("expires", NOW.isoformat())]:
            alert = alerts()
            alert["features"][0]["properties"][key] = bad
            doc = standby.collect(NOW, fetch=lambda url: json.dumps(alert).encode() if url == standby.NWS else read(url))
            self.assertEqual(doc["coverage_gaps"], ["weather_mo"])
            self.assertIsNone(doc["sources"]["weather_mo"]["record_count"])
        with self.assertRaises(ValueError):
            standby._alerts(json.dumps(alerts()).encode(), NOW + timedelta(days=1))

    def test_never_substitute_wrong_inventory(self):
        for bad in (inventory(18), inventory(19).replace(b"false", b"true"),
                    inventory(19).replace(b"202636423", b"202636422"), b"<!DOCTYPE invalid>"):
            with self.assertRaises(ValueError):
                standby._inventory(bad, NOW, 19)
        with patch.object(standby, "_read", side_effect=read) as mocked:
            receipt = standby.satellite_canary(NOW)
            mocked.assert_called_once_with(standby._query(NOW, 18)[0])
            self.assertEqual(receipt["mode"], "canary")
            self.assertTrue(receipt["primary_disabled"])
            self.assertFalse(receipt["publication_approved"])

    def test_malformed_untrusted_data(self):
        for bad in [b"[]", b'{"a": 1, "a": 2}', b'{"a": NaN}', b"{}", b"0" * (standby.MAX_BYTES + 1)]:
            self.assertEqual(standby.collect(NOW, fetch=lambda _: bad)["status"], "unavailable")
        with self.assertRaises(ValueError):
            standby.collect(NOW.replace(tzinfo=None), fetch=read)
