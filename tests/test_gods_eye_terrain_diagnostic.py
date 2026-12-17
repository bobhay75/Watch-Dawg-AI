import importlib.util
import hashlib
from pathlib import Path
from types import SimpleNamespace
import unittest
from urllib.parse import parse_qs, urlparse


SPEC = importlib.util.spec_from_file_location(
    "terrain", Path(__file__).parents[1] / "scripts" / "gods_eye_terrain_diagnostic.py"
)
terrain = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(terrain)


class TerrainDiagnosticTests(unittest.TestCase):
    def test_catalog_query_is_bounded_and_public(self):
        parsed = urlparse(terrain.catalog_url())
        query = parse_qs(parsed.query)
        self.assertEqual(parsed.netloc, "tnmaccess.nationalmap.gov")
        self.assertEqual(query["bbox"], ["-94.0,36.4,-92.5,37.5"])
        self.assertEqual(query["max"], ["20"])
        self.assertEqual(query["prodFormats"], ["GeoTIFF"])

    def test_candidates_reject_unapproved_or_undated_downloads(self):
        payload = {"items": [
            {"sourceId": "ok", "downloadURL": "https://prd-tnm.s3.amazonaws.com/a.tif", "publicationDate": "2025-01-02T00:00:00Z", "sizeInBytes": 100},
            {"sourceId": "bad-host", "downloadURL": "https://example.com/a.tif", "publicationDate": "2025-01-02T00:00:00Z"},
            {"sourceId": "archive", "downloadURL": "https://prd-tnm.s3.amazonaws.com/a.zip", "publicationDate": "2025-01-02T00:00:00Z"},
            {"sourceId": "undated", "downloadURL": "https://prd-tnm.s3.amazonaws.com/b.tif"},
            {"sourceId": "payer", "downloadURL": "https://prd-tnm.s3.amazonaws.com/b.tif?x-amz-request-payer=requester", "publicationDate": "2025-01-02T00:00:00Z"},
        ]}
        rows = terrain.candidates(payload)
        self.assertEqual([row["id"] for row in rows], ["ok"])
        self.assertEqual(rows[0]["metadata_date_field"], "publicationDate")
        self.assertNotIn("acquired_utc", rows[0])

    def test_catalog_only_result_stays_explicitly_incomplete(self):
        item = {"sourceId": "one", "title": "one", "downloadURL": "https://prd-tnm.s3.amazonaws.com/a.tif", "publicationDate": "2025-01-02T00:00:00Z"}
        def unavailable(*args):
            raise OSError("synthetic offline transfer failure")
        result = terrain.collect(lambda url: {"items": [item]}, read=unavailable)
        self.assertEqual(result["catalog_status"], "retrieved")
        self.assertEqual(result["comparison"]["status"], "unavailable")
        self.assertIn("catalog-as-pixel", result["limits"])

    def test_one_catalog_candidate_still_triggers_exact_two_version_archive(self):
        requested = []
        def read(url, limit, timeout):
            requested.append((url, limit, timeout))
            if url.endswith(".xml"):
                return b"<metadata><idinfo><pubdate>20231226</pubdate></idinfo><spref><vertdef><altsys><altdatum>NAVD88</altdatum><altunits>meters</altunits></altsys></vertdef></spref><dataqual><lineage><srcinfo><srctime><timeinfo><sngdate><caldate>20170804</caldate></sngdate></timeinfo></srctime></srcinfo></lineage></dataqual></metadata>"
            return url.encode()
        def compare(old, new, *, archive):
            self.assertTrue(archive)
            self.assertIn(b"20191004", old)
            self.assertIn(b"20231226", new)
            return {"status": "completed", "method": "synthetic test only"}
        one = {"sourceId": "one", "downloadURL": "https://prd-tnm.s3.amazonaws.com/a.tif", "publicationDate": "2025-01-02T00:00:00Z"}
        result = terrain.collect(lambda _: {"items": [one]}, read=read, compare=compare)
        self.assertEqual(result["eligible_direct_rasters"], 1)
        self.assertEqual(result["comparison"]["status"], "completed")
        self.assertEqual(len(requested), 4)
        self.assertTrue(all(query[0].startswith(terrain.ARCHIVE_DIRECTORY) for query in requested))
        self.assertEqual([query[1] for query in requested], [65_000_000, 200_000, 65_000_000, 200_000])
        first = result["archive"]["products"][0]
        self.assertEqual(first["product_production_date"], "2019-10-04")
        self.assertEqual(first["raster"]["sha256"], hashlib.sha256(requested[0][0].encode()).hexdigest())
        self.assertEqual(first["metadata"]["lineage_source_time_dates"], ["20170804"])
        self.assertIn("not survey acquisition", result["archive"]["date_semantics"])

    def test_failed_catalog_still_attempts_archive_and_validates_transfer_cap(self):
        calls = []
        def failed_catalog(_):
            raise OSError("catalog offline")
        def oversized(url, limit, timeout):
            calls.append(url)
            return b""
        result = terrain.collect(failed_catalog, read=oversized)
        self.assertEqual(result["catalog_status"], "unavailable")
        self.assertEqual(result["comparison"]["status"], "unavailable")
        self.assertEqual(len(calls), 2)  # primary and fixed public mirror once each
        self.assertIn("invalid bounded response size", result["comparison"]["reason"])

    def test_native_grid_must_match_exactly(self):
        a = SimpleNamespace(crs="EPSG:4269", transform=(1, 0, 0, 0, -1, 0),
            width=3601, height=3601, count=1, dtypes=("float32",), scales=(1.,), offsets=(0.,))
        b = SimpleNamespace(**vars(a))
        self.assertTrue(terrain._exact_grid(a, b))
        b.transform = (1, 0, 0.2, 0, -1, 0)
        self.assertFalse(terrain._exact_grid(a, b))


if __name__ == "__main__":
    unittest.main()
