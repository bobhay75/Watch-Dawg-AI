"""Offline regression fixtures for the standalone public-evidence review."""
from datetime import datetime, timedelta, timezone
import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit, urlencode

from scripts import trustworthy_public_review as tw


NOW = datetime(2026, 12, 17, 8, 0, tzinfo=timezone.utc)
STAMP = NOW.isoformat()
HASH = "a" * 64
EMPTY_RSS = b'<?xml version="1.0"?><rss version="2.0"><channel></channel></rss>'


def publisher_fixture(url, feed=EMPTY_RSS):
    if url in tw.NEWS_DISCOVERY:
        return f'<head><link rel="alternate" type="application/rss+xml" href="{tw.NEWS_DISCOVERY[url]}"/></head>'.encode()
    return feed


def save(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj), encoding="utf-8")


def snapshot(root, doc):
    root.mkdir(parents=True, exist_ok=True)
    raw = b'{"collector":"fixture"}'
    (root / "latest-raw.json").write_bytes(raw)
    save(root / "latest-observations.json", {**doc, "raw_file": "latest-raw.json", "raw_sha256": hashlib.sha256(raw).hexdigest()})


def post(key, author, text, stamp=STAMP, embed=None, reply=None):
    record = {"text": text, "createdAt": stamp}
    if embed:
        record["embed"] = embed
    if reply:
        record["reply"] = reply
    return {"uri": f"at://did:plc:{author}/app.bsky.feed.post/{key}",
            "author": {"did": "did:plc:" + author, "handle": author + ".example"},
            "record": record, "indexedAt": STAMP}


def populate(root, power_count=0):
    evidence, noaa, eonet = root / "evidence", root / "noaa", root / "eonet"
    save(evidence / "watch-dawg.json", {
        "schema": "watch-dawg-public-feed-report-v1", "region": "MO", "collected_at_utc": STAMP,
        "queried_urls": {"power": ["https://poweroutmap.com/api/v1/outages/states/MO"],
                         "internet": ["https://api.ioda.inetintel.cc.gatech.edu/v2/outages/alerts"]},
        "source_failures": {}, "verification": {"feed_checks": {
            "power": {"status": "response_validated", "matching_observations": power_count},
            "internet": {"status": "response_validated", "matching_observations": 0},
        }},
    })
    save(evidence / "internet.json", {"retrieved_at": STAMP, "sources": {
        "atlas_connected": {"status": "retrieved", "url": "https://atlas.ripe.net/api/v2/probes/", "sha256": HASH, "value": 12},
        "atlas_disconnected": {"status": "retrieved", "url": "https://atlas.ripe.net/api/v2/probes/", "sha256": HASH, "value": 2},
        "cloudflare_services": {"status": "retrieved", "url": "https://www.cloudflarestatus.com/api/v2/summary.json", "sha256": HASH, "value": {"overall": {}}},
    }})
    save(evidence / "satellite_pixel.json", {"retrieved_at": STAMP, "common_pixels": 12, "scenes": [
        {"url": "https://noaa-goes19.s3.amazonaws.com/ABI-L2-CMIPC/a.nc", "sha256": HASH, "acquisition_utc": (NOW - timedelta(minutes=30)).isoformat()},
        {"url": "https://noaa-goes19.s3.amazonaws.com/ABI-L2-CMIPC/b.nc", "sha256": HASH, "acquisition_utc": (NOW - timedelta(minutes=5)).isoformat()},
    ]})
    save(evidence / "surface_catalog.json", {"retrieved_at": STAMP, "sources": {
        name: {"status": "catalog_retrieved", "url": "https://earth-search.aws.element84.com/v1/search", "scenes": [], "more_pages": True}
        for name in ("sentinel-1-grd", "sentinel-2-l2a")
    }})
    save(evidence / "terrain.json", {"retrieved_at": STAMP, "catalog_url": "https://tnmaccess.nationalmap.gov/api/v1/products",
        "catalog_status": "retrieved", "returned_products": 10, "comparison": {"status": "unavailable"}})
    spp = "https://www.spp.org/grid-conditions"
    sema = "https://sema.dps.mo.gov/newspubs/docs/dailybriefs.pdf"
    save(evidence / "utility_aggregate.json", {"schema": "watch-dawg-utility-aggregate/v1", "observed_at_utc": STAMP, "sources": {
        "spp": {"status": "retrieved", "url": spp, "final_url": spp, "sha256": HASH, "conditions": {"east": {}}},
        "sema": {"status": "retrieved", "url": sema, "final_url": sema, "sha256": HASH, "tables": {"systems": {}}},
    }})
    ioda_url = "https://api.ioda.inetintel.cc.gatech.edu/v2/signals/raw/region/4426"
    save(evidence / "regional-internet.json", {"schema": "watch-dawg-regional-internet-evidence/1", "retrieved_at_utc": STAMP, "sources": {
        "ioda_scope": {"status": "validated", "region": "Missouri", "region_code": "4426", "url": ioda_url, "sha256": HASH},
        "ioda_bgp": {"status": "comparison_available", "url": ioda_url, "sha256": HASH, "region_code": "4426", "baseline_window_count": 5},
        "ioda_ping-slash24": {"status": "incomplete_baseline", "url": ioda_url, "sha256": HASH, "region_code": "4426", "baseline_window_count": 1},
    }})
    opp = "https://joinhandshake.com/ai/opportunities/everyday-tasks-video-contributor/"
    save(evidence / "prosper.json", {"schema": "prosper-public-opportunity-evidence-v1", "collected_at_utc": STAMP, "sources": [
        {"id": "handshake-video-tasks", "source_url": opp, "final_url": opp, "response_sha256": HASH, "guaranteed_placement": False,
         "status": "live_public_terms_observed", "cost_gate": "hold_required_equipment_reimbursement_may_require_upfront_purchase"},
    ]})
    alert_url = "https://api.weather.gov/alerts/urn:oid:test"
    snapshot(noaa, {"retrieved_at": STAMP, "source": "https://api.weather.gov/alerts/active?area=MO",
        "observations": [{"id": "alert1", "source": {"name": "NOAA National Weather Service", "url": alert_url},
                          "observed_at": STAMP, "evidence": [{"kind": "primary", "url": alert_url}]}]})
    snapshot(eonet, {"retrieved_at": STAMP, "source": "https://eonet.gsfc.nasa.gov/api/v3/events",
        "events": [{"id": "event1", "source": {"name": "NASA EONET", "url": "https://eonet.gsfc.nasa.gov/api/v3/events/EONET1"},
            "missouri_point_match": False, "ozarks_point_match": False}]})
    return evidence, noaa, eonet


class RegionalCoverageReviewTests(unittest.TestCase):
    def regional(self, sources):
        rows = tw.review_regional_internet({"schema": "watch-dawg-regional-internet-evidence/1",
                                            "retrieved_at_utc": STAMP, "sources": sources}, NOW)
        self.assertEqual(len(rows), 6)
        return {r["source_id"]: r for r in rows}

    def test_national_csv_is_not_authenticated_or_local(self):
        item = {"method": "public_csv", "status": "retrieved", "api_status": "not_queried_auth_required",
                "url": "https://radar.cloudflare.com/charts/InternetOutagesTable/attachment",
                "sha256": HASH, "complete_window": False, "us_observations_7d": 2, "latest_us_start_utc": STAMP}
        def review(**changes):
            return self.regional({"cloudflare_radar_outages": {**item, **changes}})["cloudflare_radar_outages"]
        self.assertEqual(review()["coverage_status"], "bounded_catalog_documented")
        self.assertEqual(review()["summary"]["scope"], "US")
        self.assertEqual(review()["summary"]["api_status"], "not_queried_auth_required")
        self.assertFalse(review()["independently_corroborated"])
        for changes in ({"api_status": "retrieved"}, {"method": "radar_api"}, {"url": item["url"] + "?other=1"},
                        {"sha256": "invalid"}, {"complete_window": True}, {"us_observations_7d": True},
                        {"latest_us_start_utc": (NOW - timedelta(days=7)).isoformat()},
                        {"latest_us_start_utc": (NOW + timedelta(seconds=1)).isoformat()},
                        {"us_observations_7d": 0}, {"public_csv_failure": "HTTPError"}):
            rejected = review(**changes)
            self.assertEqual(rejected["coverage_status"], "unavailable_or_incomplete")
            self.assertEqual(rejected["source_urls"], [])
            self.assertIsNone(rejected["summary"]["us_observations_7d"])
        item.update(method="radar_api", api_status="retrieved",
                    url="https://api.cloudflare.com/client/v4/radar/annotations/outages?location=US&dateRange=7d&limit=100")
        self.assertEqual(review()["coverage_status"], "bounded_catalog_documented")
        self.assertEqual(review(url=item["url"].replace("US", "CA"))["coverage_status"], "unavailable_or_incomplete")
        self.assertIsNone(review(us_observations_7d=101)["summary"]["us_observations_7d"])
        self.assertEqual(review(us_observations_7d=0, latest_us_start_utc=None)["summary"]["us_observations_7d"], 0)

    def test_local_sparse_status_survives_valid_wider_context(self):
        def sample(box, size):
            w, s, e, n = box
            nested = {}
            for status in ("Connected", "Disconnected"):
                url = "https://atlas.ripe.net/api/v2/probes/?" + urlencode({
                    "country_code": "US", "is_public": "true", "latitude__gte": s, "latitude__lte": n,
                    "longitude__gte": w, "longitude__lte": e, "status_name": status, "page_size": 1, "fields": "status"})
                nested[status.lower()] = {"status": "retrieved", "url": url, "sha256": HASH,
                                          "count": size - 1 if status == "Connected" else 1,
                                          "transport_attempts": [{"status": "retrieved", "started_at": STAMP, "finished_at": STAMP}]}
            return {"scope_box": box, "country_filter": "US", "sample_size": size, "sources": nested,
                    "status": "retrieved_sample" if size >= 10 else "retrieved_sparse_sample"}
        local = sample([-94.0, 36.4, -92.5, 37.5], 5)
        wider = sample([-94.55, 35.9, -91.7, 38.0], 13)
        def review():
            return self.regional({"atlas_ozarks": local, "atlas_ozarks_regional_context": wider})["atlas_ozarks"]
        self.assertEqual(review()["coverage_status"], "unavailable_or_incomplete")
        self.assertEqual(review()["summary"]["sample_size"], 5)
        self.assertTrue(review()["summary"]["wider_context"]["threshold_met"])
        wider["sources"]["connected"]["count"] += 1
        self.assertFalse(review()["summary"]["wider_context"]["threshold_met"])
        local = sample([-94.0, 36.4, -92.5, 37.5], 10)
        self.assertEqual(review()["coverage_status"], "unavailable_or_incomplete")
        snap = local["status_snapshot"] = {
            "status":"retrieved", "connected":9, "disconnected":1, "sha256":HASH,
            "url":local["sources"]["connected"]["url"].replace("status_name=Connected&page_size=1",
                                                                  "status__in=1%2C2&page_size=100"),
            "transport_attempts":[{"status":"retrieved","started_at":STAMP,"finished_at":STAMP}]}
        self.assertEqual(review()["coverage_status"], "source_documented")
        for updates in ({"connected":10}, {"disconnected":True}, {"sha256":"bad"},
                        {"url":snap["url"]+"&more=true"}, {"transport_attempts":[]}):
            saved = dict(snap)
            snap.update(updates)
            self.assertEqual(review()["coverage_status"], "unavailable_or_incomplete")
            snap.update(saved)
        local["sources"]["connected"]["url"] = wider["sources"]["connected"]["url"]
        self.assertEqual(review()["coverage_status"], "unavailable_or_incomplete")
        local = sample([-94.0, 36.4, -92.5, 37.5], 10)
        local["sources"]["connected"]["transport_attempts"][0]["started_at"] = (NOW - timedelta(days=1)).isoformat()
        self.assertEqual(review()["coverage_status"], "unavailable_or_incomplete")

    def test_utility_context_cannot_satisfy_numerical_gate(self):
        url = "https://poweroutmap.com/api/v1/outages/counties/29209"
        county = {"status": "retrieved", "county": "Stone", "fips": "29209", "state": "MO", "customers": 14,
                  "customers_out": 3, "url": url, "final_url": url, "source": "Power Out Map", "sha256": HASH,
                  "source_url": "https://poweroutmap.com/", "bytes": 180, "observed_at_utc": STAMP}
        index = "https://www.whiteriver.org/about-us/media-room/news-release-library/"
        bulletin = {"status": "retrieved", "url": index, "final_url": index, "sha256": HASH, "bytes": 512,
                    "latest_publication_date": "2026-12-16", "dated_bulletins": 3, "recent_topic_matches": 1}
        doc = {"schema": "watch-dawg-utility-aggregate/v1", "observed_at_utc": STAMP, "sources": {},
               "direct_provider_bulletins": {"white_river": bulletin}, "county_power_context": {"29209": county}}
        def review():
            rows = tw.review_utility(doc, NOW)
            self.assertEqual(len(rows), 3)
            direct = next(row for row in rows if row["source_id"] == "direct_local_utility")
            self.assertEqual(direct["coverage_status"], "unavailable_or_incomplete")
            self.assertFalse(direct["summary"]["direct_utility_collection_performed"])
            return direct["summary"]
        self.assertIn("white_river", review()["provider_bulletin_indexes"])
        self.assertEqual(review()["county_aggregator_context"]["29209"]["customers_out"], 3)
        for key, value in (("customers_out", 15), ("sha256", "no"), ("county", "Taney"),
                           ("final_url", index), ("observed_at_utc", (NOW - timedelta(hours=2)).isoformat())):
            original = county[key]
            county[key] = value
            self.assertFalse(review()["county_aggregator_context"])
            county[key] = original
        bulletin["latest_publication_date"] = "2026-12-18"
        self.assertFalse(review()["provider_bulletin_indexes"])


class PublicReviewTests(unittest.TestCase):
    def test_sema_explicit_lower_bound_is_not_upgraded_to_exact_count(self):
        replay = json.loads((Path(__file__).parent / "fixtures/trustworthy_live_receipt_50004917067.json").read_text())
        utility = copy.deepcopy(replay["utility"])
        target = utility["sources"]["sema"]["tables"]["systems"]["aggregates"]
        target["City of Springfield"] = {"status": "aggregate_retrieved", "customers_minimum": 120000, "customer_count_qualifier": "at_least", "outages": 2, "customers_affected": 30}
        def review():
            row = next(r for r in tw.review_utility(utility, tw.utc(replay["review_at_utc"])) if r["source_id"] == "sema")
            return row["summary"]["published_sections"]["systems"]["documented_aggregates"]
        row = review()["City of Springfield"]
        self.assertEqual(row["customers_minimum"], 120000)
        self.assertEqual(row["customer_count_qualifier"], "at_least")
        self.assertNotIn("customers", row)
        target["City of Springfield"]["customers"] = 120000
        self.assertNotIn("City of Springfield", review())

    def test_actual_retained_archive_and_partial_sema_replay(self):
        replay = json.loads((Path(__file__).parent / "fixtures/trustworthy_live_receipt_50004917067.json").read_text())
        now = tw.utc(replay["review_at_utc"])
        terrain = replay["terrain"]
        archive = tw.review_archive(terrain["archive"], now, stamp=terrain["retrieved_at"])[0]
        self.assertEqual(archive["coverage_status"], "analysis_receipt_documented")
        self.assertEqual(archive["summary"]["reported_common_valid_cells"], 7804825)
        self.assertEqual(archive["summary"]["reported_common_valid_fraction"], 1.0)
        self.assertFalse(archive["independently_corroborated"])
        self.assertEqual(archive["incident_claim_status"], "unresolved")
        utility = {r["source_id"]: r for r in tw.review_utility(replay["utility"], now)}
        sema = utility["sema"]
        self.assertEqual(sema["coverage_status"], "unavailable_or_incomplete")
        self.assertEqual(sema["summary"]["documented_aggregate_sections"], 1)
        self.assertEqual(sema["summary"]["unavailable_sections"], ["cooperatives"])
        self.assertEqual(sema["summary"]["published_sections"]["systems"]["documented_aggregates"]["Liberty Utilities"]["customers_affected"], 0)
        self.assertEqual(sema["summary"]["published_sections"]["systems"]["unavailable_aggregate_labels"], ["City of Springfield"])
        self.assertEqual(utility["direct_local_utility"]["coverage_status"], "unavailable_or_incomplete")

    def test_archive_replay_rejects_bad_alignment_datum_hash_mask_and_bounds(self):
        replay = json.loads((Path(__file__).parent / "fixtures/trustworthy_live_receipt_50004917067.json").read_text())
        now, terrain = tw.utc(replay["review_at_utc"]), replay["terrain"]
        original = terrain["archive"]
        def assert_refused(change):
            altered = copy.deepcopy(original)
            change(altered)
            reviewed = tw.review_archive(altered, now, stamp=terrain["retrieved_at"])[0]
            self.assertEqual(reviewed["coverage_status"], "unavailable_or_incomplete")
            self.assertIsNone(reviewed["summary"]["reported_common_valid_cells"])
        assert_refused(lambda a: a["comparison"].update(method="same-grid synthetic comparison"))
        assert_refused(lambda a: a["comparison"].update(common_valid_fraction=0.99))
        assert_refused(lambda a: a["comparison"].update(geometric_overlap_fraction=0.7))
        assert_refused(lambda a: a["comparison"].update(raster_headers=[]))
        assert_refused(lambda a: a["comparison"]["raster_headers"][0].update(bounds=[-99.0, 35.99, -93.0, 37.0]))
        assert_refused(lambda a: a["products"][0]["metadata"].update(vertical_datum=["unknown"]))
        assert_refused(lambda a: a["products"][0]["metadata"].update(vertical_units=["feet"]))
        assert_refused(lambda a: a["products"][1]["raster"].update(sha256=a["products"][0]["raster"]["sha256"]))
        exact = copy.deepcopy(original)
        exact["comparison"]["raster_headers"][1] = copy.deepcopy(exact["comparison"]["raster_headers"][0])
        exact["comparison"].update(alignment="exact native grid; no resampling", method="direct quality-masked GeoTIFF archive version comparison; exact native grid; no resampling")
        self.assertEqual(tw.review_archive(exact, now, stamp=terrain["retrieved_at"])[0]["coverage_status"], "analysis_receipt_documented")

    def test_partial_sema_rejects_bad_timestamp_or_invalid_aggregate(self):
        replay = json.loads((Path(__file__).parent / "fixtures/trustworthy_live_receipt_50004917067.json").read_text())
        now = tw.utc(replay["review_at_utc"])
        for change in (lambda t: t.update(age_hours=0), lambda t: t["aggregates"]["Liberty Utilities"].update(customers_affected=9999999)):
            utility = copy.deepcopy(replay["utility"])
            change(utility["sources"]["sema"]["tables"]["systems"])
            sema = next(r for r in tw.review_utility(utility, now) if r["source_id"] == "sema")
            self.assertEqual(sema["coverage_status"], "unavailable_or_incomplete")
            self.assertEqual(sema["summary"]["documented_aggregate_sections"], 0)

    def test_reviews_multiple_actual_collector_schemas_without_claim_promotion(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = populate(Path(tmp))
            report = tw.review(*paths, now=NOW)
        by_id = {r["source_id"]: r for r in report["source_reviews"]}
        self.assertEqual(len(by_id), 26)
        self.assertEqual(by_id["nasa_eonet"]["evidence_kind"], "curated_event_catalog")
        self.assertEqual(by_id["cloudflare_services"]["evidence_kind"], "provider_service_status")
        self.assertEqual(by_id["noaa_goes19"]["coverage_status"], "analysis_receipt_documented")
        self.assertEqual(by_id["usgs_3dep"]["coverage_status"], "bounded_catalog_documented")
        self.assertEqual(by_id["usgs_historical_archive"]["coverage_status"], "unavailable_or_incomplete")
        self.assertEqual(by_id["spp"]["coverage_status"], "source_documented")
        self.assertEqual(by_id["direct_local_utility"]["coverage_status"], "unavailable_or_incomplete")
        self.assertEqual(by_id["ioda_bgp"]["coverage_status"], "analysis_receipt_documented")
        self.assertEqual(by_id["ioda_ping-slash24"]["coverage_status"], "unavailable_or_incomplete")
        self.assertEqual(by_id["handshake-video-tasks"]["summary"]["upfront_cost_gate"], "hold_or_manual_cost_confirmation_required")
        self.assertEqual(by_id["poweroutmap_aggregator"]["summary"]["matching_observations"], 0)
        self.assertEqual(report["file_receipts"]["noaa_snapshot"]["retained_raw_sha256"], hashlib.sha256(b'{"collector":"fixture"}').hexdigest())
        self.assertEqual(report["coverage_status"], "incomplete")
        self.assertEqual(report["verified_incident_claims"], 0)
        self.assertFalse(report["public_release_approved"])

    def test_social_dedup_shared_dependencies_and_publication_time(self):
        text = "Missouri power outage https://example.org/story?utm_source=a"
        posts = [post("a", "alice", text), post("b", "bob", "Ozarks power outage https://example.org/story?utm_source=b"),
                 post("c", "alice", "Missouri power outage update"),
                 post("d", "carol", "Branson outage"),  # ambiguous regional keyword rejected
                 post("e", "dave", "Missouri power outage", (NOW - timedelta(days=2)).isoformat()),
                 post("f", "eve", "90-day blackout rumor")]
        seen_urls = []
        def fetch(url):
            seen_urls.append(url)
            return {"posts": posts, "cursor": "bounded-more"}, HASH
        result = tw.collect_social(NOW, fetch)
        self.assertEqual(len(seen_urls), len(tw.SOCIAL_QUERIES))
        self.assertTrue(all(parse_qs(urlsplit(u).query)["limit"] == ["20"] for u in seen_urls))
        self.assertEqual(result["unique_candidates"], 4)
        self.assertEqual(sorted(x["unique_posts"] for x in result["dependency_clusters"]), [1, 3])
        self.assertEqual(result["independent_witness_count"], None)
        self.assertEqual(result["verified_claims"], 0)
        self.assertTrue(all(x["event_time_utc"] is None for x in result["candidates"]))
        rendered = json.dumps(result)
        self.assertNotIn("did:plc:", rendered)
        self.assertNotIn("alice.example", rendered)
        self.assertNotIn("example.org/story", rendered)
        self.assertNotIn("power outage update", rendered)

    def test_public_fallback_tags_keep_denials_and_require_explicit_region(self):
        def status(key, body, **kwargs):
            return {"uri": "https://mastodon.social/@fixture/" + key,
                    "account": {"url": "https://mastodon.social/@fixture"},
                    "visibility": "public", "sensitive": False, "reblog": None,
                    "created_at": STAMP, "content": body, **kwargs}
        posts = [status("1", "<p>#<span>BransonMO</span> #PowerOutage</p>"),
                 status("2", "#SpringfieldMO #InternetOutage"), status("3", "#MOwx #NoPower"),
                 status("4", "Springfield #InternetOutage"), status("5", "#PowerOutage"),
                 status("6", "#BransonMO power outage", visibility="private"),
                 status("7", "#MOwx power outage", sensitive=True),
                 status("8", "#MOwx power outage", reblog={}),
                 status("9", "#MOwx #NoPower", created_at=(NOW - timedelta(days=2)).isoformat())]
        calls = []
        def fetch(url):
            calls.append(url)
            if url.startswith(tw.PUBLIC_SEARCH):
                raise HTTPError(url, 403, "denied", {}, None)
            return posts, HASH
        result = tw.collect_social(NOW, fetch)
        self.assertEqual({urlsplit(x).path.split("/")[-1] for x in calls if x in tw.PUBLIC_TAGS},
                         {"missouri", "ozarks", "bransonmo", "springfieldmo", "mowx", "poweroutage", "internetoutage"})
        self.assertEqual(sum(r.get("http_code") == 403 for r in result["query_receipts"]), len(tw.SOCIAL_QUERIES))
        self.assertEqual(result["status"], "unavailable_or_incomplete")
        self.assertEqual(result["unique_candidates"], 3)
        for receipt in result["query_receipts"]:
            if receipt.get("platform") == "mastodon.social":
                self.assertEqual(receipt["recent_publications"], 5)
        self.assertEqual(sorted(r["signal_topic"] for r in result["candidates"]), ["communications","power","power"])
        self.assertEqual(len(result["dependency_clusters"]), 1)
        self.assertNotIn("@fixture", json.dumps(result))
        self.assertNotIn("#MOwx", json.dumps(result))
        self.assertEqual(result["verified_claims"], 0)

    def test_publisher_index_never_substitutes_update_or_path_date(self):
        root = tw.KY3_ORIGIN + "/2026/12/17/"
        urls = [root+str(i)+"-story/" for i in range(6)]
        bad = [urls[0]+"?query", urls[1]+"#fragment", "https://outside.invalid/2026/12/17/story/"]
        page = ("<html>"+ "".join(f'<a href="{x}">News</a>' for x in bad+urls)+"</html>").encode()
        calls = []
        def fetch(url):
            if url == tw.KY3_INDEX:
                return page
            if url not in urls+bad:
                return publisher_fixture(url)
            calls.append(url)
            key = "article:published_time" if url == urls[0] else "article:modified_time"
            return (f'<meta property="og:url" content="{url}"><meta property="og:title" content="Local">'
                    f'<meta property="{key}" content="{STAMP}">').encode()
        row = tw.collect_local_news(NOW,fetch)["publisher_receipts"][0]
        self.assertEqual(calls,urls[:3])
        self.assertEqual(row["feed_status"], "html_instead_of_rss")
        self.assertEqual((row["recent_publications"],row["missing_publication"]),(1,2))
        self.assertNotIn(root,json.dumps(row))
        def denied(url):
            raise HTTPError(url,403,"denied",{},None)
        evidence = {}
        with self.assertRaises(ValueError):
            tw.ky3_publications(page,denied,evidence)
        self.assertEqual(len(evidence["article_receipts"]),1)

    def test_news_discovery_requires_exact_publisher_advertisement(self):
        home = "https://933kwto.com/"
        good = publisher_fixture(home)
        self.assertEqual(tw.advertised_feed(home, good.replace(home.encode(), b"/")), tw.NEWS_DISCOVERY[home])
        for href in ("https://933kwto.com.example.org/feed/", "//example.org/feed/",
                     "https://user@933kwto.com/feed/", "/comments/feed/", "/feed/?track=1",
                     "http://933kwto.com/feed/", "/feed/#ref"):
            page = good.replace(tw.NEWS_DISCOVERY[home].encode(), href.encode())
            with self.subTest(href=href), self.assertRaises(tw.FeedNotAdvertised):
                tw.advertised_feed(home, page)
        for page in (b'<base href="https://example.org/">' + good, good.replace(b"head", b"body"),
                     good.replace(b"alternate", b"stylesheet"), good.replace(b"application/rss+xml", b"text/html")):
            with self.assertRaises(tw.FeedNotAdvertised):
                tw.advertised_feed(home, page)
        with self.assertRaises(ValueError):
            tw.fetch_news("https://933kwto.com/comments/feed/")

    def test_news_discovery_preserves_primary_and_secondary_denials(self):
        urls = []
        homes = list(tw.NEWS_DISCOVERY)
        def load(url):
            urls.append(url)
            if url in (homes[0], tw.NEWS_DISCOVERY[homes[1]], tw.LOCAL_NEWS_FEEDS["springfield_daily_citizen"]):
                raise HTTPError(url, 401, "unauthorized", {}, None)
            if url == homes[2]:
                return b"<head>Publisher has no advertised feed</head>"
            return publisher_fixture(url)
        result = tw.collect_local_news(NOW, load)
        self.assertEqual(result["status"], "unavailable_or_incomplete")
        failures = {row["url"]: row for row in result["publisher_receipts"] if row["status"] == "unavailable"}
        self.assertEqual(len(failures), 4)
        self.assertEqual(failures[homes[0]]["stage"], "discovery")
        self.assertEqual(failures[homes[2]]["error_type"], "FeedNotAdvertised")
        self.assertEqual(failures[tw.LOCAL_NEWS_FEEDS["springfield_daily_citizen"]]["http_code"], 401)
        failed_feed = failures[tw.NEWS_DISCOVERY[homes[1]]]
        self.assertEqual(failed_feed["stage"], "feed")
        self.assertEqual(failed_feed["http_code"], 401)
        self.assertEqual(failed_feed["discovery_sha256"], tw.digest(publisher_fixture(homes[1])))
        self.assertNotIn(tw.NEWS_DISCOVERY[homes[0]], urls)
        self.assertNotIn(tw.NEWS_DISCOVERY[homes[2]], urls)
        self.assertEqual(len(urls), len(set(urls)))

    def test_topic_overlap_is_not_corroboration(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = populate(Path(tmp), power_count=1)
            report = tw.review(*paths, now=NOW, collect_public_social=True,
                               social_fetcher=lambda url: ({"posts": [post("a", "alice", "Missouri power outage")]}, HASH),
                               news_fetcher=publisher_fixture)
        self.assertEqual(len(report["thematic_overlap_review_candidates"]), 1)
        self.assertEqual(report["thematic_overlap_review_candidates"][0]["classification"], "thematic_overlap_review_required")
        self.assertEqual(report["independently_corroborated_claims"], 0)

    def test_failed_social_or_missing_snapshot_remains_incomplete(self):
        def fail(url):
            raise OSError("unavailable")
        with tempfile.TemporaryDirectory() as tmp:
            paths = populate(Path(tmp))
            (paths[1] / "latest-raw.json").write_bytes(b"tampered")
            report = tw.review(*paths, now=NOW, collect_public_social=True, social_fetcher=fail,
                               news_fetcher=publisher_fixture)
        self.assertEqual(report["public_social"]["status"], "unavailable_or_incomplete")
        self.assertEqual(report["local_news"]["status"], "bounded_sample")
        self.assertEqual(report["coverage_status"], "incomplete")
        self.assertIn("noaa_snapshot", {r["source_id"] for r in report["source_reviews"] if r["coverage_status"] == "unavailable_or_incomplete"})

    def test_news_receipts_publication_not_event_and_duplicate_headlines(self):
        def rss(url):
            if url in tw.NEWS_DISCOVERY:
                return publisher_fixture(url)
            base = url.removesuffix("feed/")
            return f'''<rss version="2.0"><channel>
              <item><title>Missouri power outage fixture</title><description>Private-to-fixture excerpt</description>
                <link>{base}fixture/?utm_source=test</link><pubDate>Thu, 17 Dec 2026 07:00:00 GMT</pubDate></item>
              <item><title>Missouri power outage fixture</title><link>{base}stale/</link><pubDate>Tue, 15 Dec 2026 07:00:00 GMT</pubDate></item>
              <item><title>Missouri power outage fixture</title><link>https://unapproved.example/story</link><pubDate>Thu, 17 Dec 2026 07:00:00 GMT</pubDate></item>
              <item><title>Missouri power outage fixture</title><link>{base}unknown-time/</link></item>
            </channel></rss>'''.encode()
        result = tw.collect_local_news(NOW, rss)
        self.assertEqual(result["status"], "bounded_sample")
        self.assertEqual(result["unique_candidates"], len(tw.LOCAL_NEWS_FEEDS))
        self.assertEqual(len(result["dependency_clusters"]), 1)
        self.assertTrue(all(x["event_time_utc"] is None and x["claim_status"] == "unresolved_public_report" for x in result["candidates"]))
        self.assertTrue(all(x["rejected_links"] == 1 and x["missing_publication"] == 1 for x in result["publisher_receipts"]))
        self.assertTrue(all(x["response_sha256"] == tw.digest(rss(x["url"])) for x in result["publisher_receipts"]))
        self.assertNotIn("Private-to-fixture", json.dumps(result))
        self.assertNotIn("Missouri power outage fixture", json.dumps(result))
        self.assertNotIn("utm_source", json.dumps(result))
        self.assertEqual(result["verified_claims"], 0)
        self.assertIsNone(result["independent_witness_count"])

    def test_news_rejects_html_dtd_and_atom_updated_not_publication(self):
        for raw in (b"<html><body>not feed</body></html>", b'<!DOCTYPE rss [<!ENTITY x "e">]><rss><channel/></rss>'):
            with self.assertRaises(ValueError):
                tw.feed_items(raw)
        atom = b'''<feed xmlns="http://www.w3.org/2005/Atom"><entry>
          <title>Missouri power outage</title><link href="https://sgfcitizen.org/article/"/>
          <updated>2026-12-17T07:00:00Z</updated></entry></feed>'''
        result = tw.collect_local_news(NOW, lambda url: publisher_fixture(url, atom))
        self.assertEqual(result["unique_candidates"], 0)
        self.assertTrue(all(x["missing_publication"] == 1 for x in result["publisher_receipts"]))

    def test_rejects_lookalike_hosts_and_stale_receipts(self):
        self.assertFalse(tw.source_url("https://api.weather.gov.example.org/alerts/fake", "noaa"))
        self.assertFalse(tw.source_url("https://evil.example/?https://api.weather.gov/alerts/fake", "noaa"))
        self.assertFalse(tw.fresh((NOW - timedelta(days=1)).isoformat(), NOW))


class SupplementalEvidenceTests(unittest.TestCase):
    def test_index_cannot_pass_catalog_or_report_zero_products(self):
        from scripts import gods_eye_terrain_diagnostic as terrain
        doc = {"retrieved_at": STAMP, "catalog_url": terrain.catalog_url(1), "catalog_max_products": 1,
               "catalog_status": "unavailable", "returned_products": 0, "comparison": {},
               "catalog_fallback": {"url": terrain.index_url(), "status": "availability_only", "feature_count": 10,
                                    "sha256": HASH, "bytes": 30, "retrieved_at": STAMP}}
        def check():
            return tw.review_terrain(doc, NOW)[0]
        self.assertEqual(check()["coverage_status"], "unavailable_or_incomplete")
        self.assertIsNone(check()["summary"]["catalog_records"])
        self.assertEqual(check()["summary"]["index_context"]["feature_count"], 10)
        doc["catalog_fallback"]["url"] += "&other=1"
        self.assertNotIn("index_context", check()["summary"])
        doc.update(catalog_status="retrieved",returned_products=1)
        self.assertEqual(check()["coverage_status"],"bounded_catalog_documented")
        doc["returned_products"] = 10
        self.assertEqual(check()["coverage_status"],"unavailable_or_incomplete")

    def test_grid_requires_correct_pages_and_deduplicated_count(self):
        from scripts import gods_eye_terrain_diagnostic as terrain
        pages=[{"url":terrain.catalog_url(5,box),"status":"retrieved","retrieved_at":STAMP,
                "bytes":600,"sha256":HASH,"returned_products":1,"product_hashes":[HASH]}
                for box in terrain.GRID_BOXES]
        grid={"status":"retrieved","pages":pages,"unique_products":1}
        doc={"retrieved_at":STAMP,"catalog_url":terrain.catalog_url(1),"catalog_max_products":1,
             "catalog_status":"unavailable","returned_products":None,"comparison":{},"catalog_grid":grid}
        def check():
            return tw.review_terrain(doc,NOW)[0]
        self.assertEqual(check()["coverage_status"],"bounded_catalog_documented")
        self.assertEqual(check()["summary"]["catalog_records"],1)
        for change in ({"url":pages[0]["url"]},{"status":"unavailable"},{"bytes":0},
                       {"returned_products":2,"product_hashes":[HASH,HASH]},
                       {"sha256":"x"},{"retrieved_at":(NOW-timedelta(days=1)).isoformat()}):
            pages[1]=dict(pages[1],**change)
            self.assertEqual(check()["coverage_status"],"unavailable_or_incomplete")
            pages[1]=dict(pages[0],url=terrain.catalog_url(5,terrain.GRID_BOXES[1]))
        grid["unique_products"]=4
        self.assertIsNone(check()["summary"]["catalog_records"])
        grid.update(unique_products=1,status="partial")
        pages[-1]={"url":pages[-1]["url"],"status":"unavailable"}
        self.assertEqual(check()["summary"]["grid_pages"],3)
        self.assertIsNone(check()["summary"]["catalog_records"])

    def test_direct_provider_digest_and_counts(self):
        item = {"provider":"White River Valley Electric Cooperative","url":"https://whiteriver.outagemap.coop/",
                "method":"visible_provider_summary","observed_at_utc": STAMP,"customers":100,
                "customers_out":1,"status":"retrieved"}
        item["sha256"] = tw.digest_text(json.dumps(item, sort_keys=True))
        doc = {"schema":"watch-dawg-utility-aggregate/v1", "observed_at_utc":STAMP, "sources":{},
               "direct_utility_coverage":{"status":"public_summary_observed","summary":item}}
        def check():
            return tw.review_utility(doc, NOW)[-1]
        self.assertTrue(check()["summary"]["direct_utility_collection_performed"])
        self.assertEqual(check()["coverage_status"],"unavailable_or_incomplete")
        ozark = dict(item, provider="Ozark Electric Cooperative",url="https://ozarkelectric.outagemap.coop/")
        ozark.pop("sha256")
        ozark["sha256"] = tw.digest_text(json.dumps(ozark, sort_keys=True))
        group = doc["direct_utility_coverage"]["provider_summaries"] = {"ozark_electric":ozark,"white_river":item}
        self.assertEqual(set(check()["summary"]["verified_providers"]),set(group))
        self.assertEqual(check()["coverage_status"],"unavailable_or_incomplete")
        group["ozark_electric"] = item
        self.assertEqual(list(check()["summary"]["verified_providers"]),["white_river"])
        item["customers_out"] = 2
        self.assertFalse(check()["summary"]["direct_utility_collection_performed"])

    def test_neighbors_cannot_replace_direct_target_operators(self):
        from scripts import watch_dawg_utility_aggregate as utility
        text = "Last Updated 12/17/2026 2:00 AM CST\nCustomers Out: 0\nTotal Customers: 123\n"
        group = {k:utility._visible_summary(text,NOW,provider=k)
                 for k in ("white_river","new_mac","ozark_electric","webster_electric","sac_osage","ozark_border")}
        doc = {"schema":"watch-dawg-utility-aggregate/v1", "observed_at_utc":STAMP, "sources":{},
               "direct_utility_coverage":{"status":"public_summary_observed","provider_summaries":group,
                                          "summary":group["white_river"]}}
        row = tw.review_utility(doc,NOW)[-1]
        self.assertEqual(row["coverage_status"], "unavailable_or_incomplete")
        self.assertEqual(row["summary"]["supplemental_providers"], ["ozark_border","sac_osage"])
        self.assertEqual(row["summary"]["missing_providers"], ["barry","liberty","southwest","springfield"])
        self.assertEqual(row["summary"]["no_verified_endpoint"], ["barry","liberty"])

    def test_national_context_is_never_radar(self):
        from scripts import regional_internet_evidence as region
        context = region.national_alert_context(NOW, lambda url: ({"data":[]}, HASH))
        doc = {"schema":"watch-dawg-regional-internet-evidence/1", "retrieved_at_utc":STAMP, "sources":{},
               "national_alert_context":context}
        review = tw.review_regional_internet(doc,NOW)[-1]
        self.assertEqual(review["coverage_status"],"unavailable_or_incomplete")
        self.assertIn("secondary_ioda_context",review["summary"])


if __name__ == "__main__":
    unittest.main()
