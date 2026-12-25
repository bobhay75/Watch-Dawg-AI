import importlib.util
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlparse


SPEC = importlib.util.spec_from_file_location(
    "terrain", Path(__file__).parents[1] / "scripts" / "gods_eye_terrain_diagnostic.py"
)
terrain = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(terrain)


class TerrainDiagnosticTests(unittest.TestCase):
    def test_catalog_504_retry_is_bounded_and_denial_is_not_retried(self):
        attempts = []
        with patch.object(terrain.time, "sleep") as sleep:
            outcomes = iter([HTTPError(terrain.catalog_url(), 504, "temporary", {}, None), {"items": []}])
            def fetch(_):
                value = next(outcomes)
                if isinstance(value, Exception):
                    raise value
                return value
            self.assertEqual(terrain._catalog_with_retry(terrain.catalog_url(), fetch, attempts), {"items": []})
            self.assertEqual([row["status"] for row in attempts], ["failed", "retrieved"])
            sleep.assert_called_once_with(1)
        attempts = []
        with patch.object(terrain.time, "sleep") as sleep:
            with self.assertRaises(HTTPError):
                terrain._catalog_with_retry(terrain.catalog_url(), lambda _: (_ for _ in ()).throw(HTTPError(terrain.catalog_url(), 403, "denied", {}, None)), attempts)
            self.assertEqual(len(attempts), 1)
            sleep.assert_not_called()

    def test_catalog_query_is_bounded_and_public(self):
        parsed = urlparse(terrain.catalog_url())
        query = parse_qs(parsed.query)
        self.assertEqual(parsed.netloc, "tnmaccess.nationalmap.gov")
        self.assertEqual(query["bbox"], ["-94.0,36.4,-92.5,37.5"])
        self.assertEqual(query["max"], ["20"])
        self.assertEqual(query["prodFormats"], ["GeoTIFF"])

    def test_two_timeouts_reduce_page_size_only(self):
        fetch = Mock(side_effect=[TimeoutError(), TimeoutError(), {"items": [{"sourceId": "sample"}]}])
        reader = Mock()
        with patch.object(terrain.time, "sleep"):
            result = terrain.collect(fetch, read=lambda *_: b"", read_index=reader)
        urls = [call.args[0] for call in fetch.call_args_list]
        self.assertEqual(urls, [terrain.catalog_url(), terrain.catalog_url(), terrain.catalog_url().replace("max=20", "max=1")])
        self.assertEqual(urls, [a["url"] for a in result["catalog_attempts"]])
        self.assertEqual(result["catalog_max_products"], 1)
        self.assertEqual(result["catalog_url"], urls[-1])
        self.assertEqual(result["catalog_status"], "retrieved")
        self.assertEqual(result["returned_products"], 1)
        reader.assert_not_called()

    def test_gateway_outage_uses_footprints_but_does_not_clear_catalog_gap(self):
        raw = b'{"count":48}'
        reader = Mock(return_value=raw)
        fetch = Mock(side_effect=HTTPError(terrain.catalog_url(), 504, "timeout", {}, None))
        with patch.object(terrain.time, "sleep"), patch.object(terrain, "_archive_compare",
                return_value={"comparison": {"status": "completed"}}):
            result = terrain.collect(fetch, read_index=reader)
        self.assertEqual(fetch.call_count, 3)
        reader.assert_called_once_with(terrain.index_url())
        fallback = result["catalog_fallback"]
        self.assertEqual(fallback["status"], "availability_only")
        self.assertEqual(fallback["feature_count"], 48)
        self.assertEqual(fallback["sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(fallback["bytes"], len(raw))
        self.assertEqual(result["catalog_status"], "unavailable")
        self.assertIsNone(result["returned_products"])
        self.assertIsNone(result["eligible_direct_rasters"])
        self.assertEqual(result["status"], "comparison_completed_with_catalog_gap")
        params = parse_qs(urlparse(fallback["url"]).query)
        self.assertEqual(params["geometry"], parse_qs(urlparse(terrain.catalog_url()).query)["bbox"])
        self.assertEqual(params["inSR"], ["4326"])
        self.assertEqual(params["returnGeometry"], ["false"])
        self.assertEqual(params["returnCountOnly"], ["true"])

    def test_invalid_index_is_unavailable_and_no_data_leaks(self):
        for data in (b'', b'<html>secret</html>', b'{"error":"secret"}', b'{"count":false}', b'{"count":-1}',
                     b'{"count":null}', b'{"count":1,"count":2}', b'{"count":5,"error":1}',
                     b'{"count":1}'+b' '*8192, b'[["count",1]]', b'{"count":"7"}'):
            result = terrain._availability(lambda _: data)
            self.assertEqual(result["status"], "unavailable")
            self.assertNotIn("feature_count", result)
            self.assertNotIn("secret", str(result))
        self.assertEqual(terrain._availability(lambda _: b'{"count":0}')["feature_count"], 0)
        with self.assertRaises(ValueError):
            terrain._NoRedirect().redirect_request(None)
        with self.assertRaises(ValueError):
            terrain._read_index(terrain.index_url() + "&extra=yes")

    def test_no_index_request_after_denied_rate_limited_or_bad_payload(self):
        for code in (403, 429):
            fetch = Mock(side_effect=HTTPError(terrain.catalog_url(), code, "unavailable", {}, None))
            reader = Mock()
            with patch.object(terrain.time, "sleep"):
                result = terrain.collect(fetch, read=lambda *_: b"", read_index=reader)
            self.assertEqual(result["catalog_url"], terrain.catalog_url())
            reader.assert_not_called()
        for rows in ({"items": [{}, {}]}, {"items": [{"title":"a"}, {"title":"b"}]},
                     {"items": [], "error": "error"}):
            reader = Mock()
            fetch = Mock(side_effect=[TimeoutError(), TimeoutError(), rows])
            with patch.object(terrain.time, "sleep"):
                result = terrain.collect(fetch, read=lambda *_: b"", read_index=reader)
            self.assertEqual(result["catalog_status"], "unavailable")
            reader.assert_not_called()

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

    def test_grid_pages_are_spatially_bounded_deduplicated_and_auditable(self):
        primary = Mock(side_effect=HTTPError(terrain.catalog_url(), 504, "timeout", {}, None))
        index = Mock()
        pages = [json.dumps({"total": 92, "items": [{"sourceId": "shared"}, {"sourceId": f"tile{i}"}]}).encode()
                 for i in range(4)]
        grid = Mock(side_effect=pages)
        with patch.object(terrain.time, "sleep"), patch.object(terrain, "_archive_compare",
                return_value={"comparison": {"status": "completed"}}):
            report = terrain.collect(primary, read_grid=grid, read_index=index)
        index.assert_not_called()
        self.assertEqual(report["status"], "comparison_completed_with_grid_catalog")
        self.assertEqual(report["catalog_status"], "unavailable")
        self.assertIsNone(report["returned_products"])
        result = report["catalog_grid"]
        self.assertEqual(result["status"], "retrieved")
        self.assertEqual(result["unique_products"], 5)
        self.assertEqual(grid.call_count, 4)
        self.assertNotIn("tile1", str(result))
        self.assertEqual(terrain.GRID_BOXES, ((-94.0, 36.4, -93.25, 36.95), (-93.25, 36.4, -92.5, 36.95),
                                              (-94.0, 36.95, -93.25, 37.5), (-93.25, 36.95, -92.5, 37.5)))
        for i, page in enumerate(result["pages"]):
            self.assertEqual(page["url"], terrain.catalog_url(5, terrain.GRID_BOXES[i]))
            self.assertEqual(grid.call_args_list[i].args, (page["url"], 15))
            self.assertEqual(page["bytes"], len(pages[i]))
            self.assertEqual(page["sha256"], hashlib.sha256(pages[i]).hexdigest())
            self.assertIn(hashlib.sha256(b"shared").hexdigest(), page["product_hashes"])
            self.assertEqual(page["returned_products"], 2)

    def test_grid_partial_retains_gap_and_never_queries_past_denial(self):
        for code in (403, 429):
            grid = Mock(side_effect=[b'{"items":[],"total":0}', HTTPError("https://example.org", code, "blocked", {}, None)])
            with patch.object(terrain.time, "sleep"), patch.object(terrain, "_archive_compare",
                    return_value={"comparison": {"status": "completed"}}):
                report = terrain.collect(Mock(side_effect=TimeoutError()), read_grid=grid,
                                         read_index=lambda _: b'{"count":1}')
            self.assertEqual(report["status"], "comparison_completed_with_catalog_gap")
            self.assertEqual(report["catalog_grid"]["status"], "partial")
            self.assertEqual(grid.call_count, 2)
            self.assertEqual([p["status"] for p in report["catalog_grid"]["pages"]],
                             ["retrieved", "unavailable", "not_queried", "not_queried"])

    def test_grid_rejects_invalid_input_and_observes_time_budget(self):
        for raw in (b'', b'X'*1_000_001, b'{"total":1,"items":[]}', b'{"items":[],"total":true}',
                    b'{"error":1,"items":[],"total":0}', b'{"items":[{}],"total":4}',
                    b'{"items":[{"sourceId":"a"},{"sourceId":"a"}],"total":3}',
                    json.dumps({"items":[{"sourceId": str(i)} for i in range(6)], "total":7}).encode()):
            with self.assertRaises(ValueError):
                terrain._grid_items(raw)
        with self.assertRaises(ValueError):
            terrain._read_grid(terrain.catalog_url(5), 1)
        with patch.object(terrain.time, "monotonic", side_effect=[0, 1, 62, 63, 63, 63]):
            fetch = Mock(return_value=b'{"items":[],"total":0}')
            result = terrain._grid_catalog(fetch)
        self.assertEqual(fetch.call_count, 1)
        self.assertEqual(result["status"], "unavailable")
        self.assertIsNone(result["unique_products"])

    def test_grid_does_not_run_on_success_denial_or_throttle(self):
        for fetch in (Mock(return_value={"items": []}),
                      Mock(side_effect=HTTPError("https://example.org", 403, "blocked", {}, None)),
                      Mock(side_effect=HTTPError("https://example.org", 429, "wait", {}, None)),
                      Mock(side_effect=HTTPError("https://example.org", 503, "wait", {"Retry-After":"10"}, None))):
            grid = Mock()
            with patch.object(terrain.time, "sleep"):
                result = terrain.collect(fetch, read=lambda *_: b"", read_grid=grid, read_index=lambda _: b'{"count":1}')
            grid.assert_not_called()
            self.assertEqual(result["catalog_grid"]["status"], "not_queried")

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
        def compare(old, new, *, archive, metadata):
            self.assertTrue(archive)
            self.assertIn(b"20191004", old)
            self.assertIn(b"20231226", new)
            self.assertEqual(len(metadata), 2)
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

    def test_alignment_requires_matched_explicit_archive_metadata(self):
        valid = {"horizontal_datum": ["North American Datum of 1983"],
                 "vertical_datum": ["North American Vertical Datum of 1988"],
                 "vertical_units": ["meters"]}
        self.assertTrue(terrain._archive_metadata_compatible([valid, valid]))
        self.assertFalse(terrain._archive_metadata_compatible([valid, {}]))
        self.assertFalse(terrain._archive_metadata_compatible([valid, {**valid, "vertical_datum": ["NGVD29"]}]))

    def test_offset_raster_regression_when_scientific_dependencies_exist(self):
        try:
            import numpy as np
            from rasterio.io import MemoryFile
            from rasterio.transform import from_origin
        except ImportError:
            self.skipTest("scientific dependencies unavailable; run after isolated wheel installation")
        # Synthetic overlapping 30x30 grids with a quarter-cell origin offset.
        # Constant +2 elevation and a nodata cell make alignment and masking explicit.
        def tif(origin, elevation, nodata_cell=None, resolution=0.001):
            data = np.full((30, 30), elevation, dtype=np.float32)
            if nodata_cell is not None:
                data[nodata_cell] = -9999.
            with MemoryFile() as memory:
                with memory.open(driver="GTiff", width=30, height=30, count=1, dtype="float32",
                                 crs="EPSG:4269", transform=from_origin(origin, 37, resolution, resolution), nodata=-9999.) as raster:
                    raster.write(data, 1)
                return memory.read()
        metadata = {"horizontal_datum": ["NAD83"], "vertical_datum": ["NAVD88"], "vertical_units": ["meters"]}
        old = tif(-93.5, 100., (10, 10))
        new = tif(-93.49975, 102., (11, 11))
        result = terrain._compare_bytes(old, new, archive=True, metadata=[metadata, metadata])
        self.assertEqual(result["status"], "completed", result)
        self.assertIn("nearest-neighbor", result["alignment"])
        self.assertEqual(result["median_new_minus_old"], 2.)
        self.assertEqual(result["rmse_change"], 2.)
        self.assertLess(result["common_valid_cells"], result["region_grid_cells"])
        self.assertEqual(len(result["raster_headers"]), 2)
        incompatible = terrain._compare_bytes(old, tif(-93.49975, 102., resolution=0.00105), archive=True, metadata=[metadata, metadata])
        self.assertEqual(incompatible["status"], "unavailable")
        self.assertIn("1 percent", incompatible["reason"])


if __name__ == "__main__":
    unittest.main()
