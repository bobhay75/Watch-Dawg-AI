import importlib.util
from datetime import datetime, timezone
from pathlib import Path
import unittest
from urllib.parse import parse_qs, urlparse


SPEC = importlib.util.spec_from_file_location(
    "surface_catalog", Path(__file__).parents[1] / "scripts" / "gods_eye_surface_catalog.py"
)
surface = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(surface)


class SurfaceCatalogTests(unittest.TestCase):
    def test_query_uses_supported_stac_sort_and_rfc3339(self):
        now = datetime(2026, 12, 15, 4, 0, tzinfo=timezone.utc)
        seen = []

        def fake(url):
            seen.append(url)
            collection = parse_qs(urlparse(url).query)["collections"][0]
            return {"type": "FeatureCollection", "features": [{
                "id": collection + "-one", "collection": collection,
                "properties": {"datetime": "2026-12-15T03:00:00Z"},
                "assets": {"visual": {}},
            }], "links": []}

        result = surface.collect(now, fake)
        self.assertTrue(all(row["status"] == "catalog_retrieved" for row in result["sources"].values()))
        for url in seen:
            query = parse_qs(urlparse(url).query)
            self.assertEqual(query["sortby"], ["-properties.datetime"])
            self.assertTrue(query["datetime"][0].endswith("Z"))
            self.assertIn("Z/", query["datetime"][0])

    def test_catalog_is_not_labeled_pixel_analysis(self):
        now = datetime(2026, 12, 15, 4, 0, tzinfo=timezone.utc)
        result = surface.collect(now, lambda url: {"type": "FeatureCollection", "features": [], "links": []})
        self.assertIn("no raster analysis", result["limits"])


if __name__ == "__main__":
    unittest.main()
