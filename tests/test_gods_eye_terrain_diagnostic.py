import importlib.util
from pathlib import Path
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
        ]}
        self.assertEqual([row["id"] for row in terrain.candidates(payload)], ["ok"])

    def test_catalog_only_result_stays_explicitly_incomplete(self):
        item = {"sourceId": "one", "title": "one", "downloadURL": "https://prd-tnm.s3.amazonaws.com/a.tif", "publicationDate": "2025-01-02T00:00:00Z"}
        result = terrain.collect(lambda url: {"items": [item]})
        self.assertEqual(result["catalog_status"], "retrieved")
        self.assertEqual(result["comparison"]["status"], "unavailable")
        self.assertIn("catalog-as-pixel", result["limits"])


if __name__ == "__main__":
    unittest.main()
