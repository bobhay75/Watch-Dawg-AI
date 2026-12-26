"""Offline cross-check of public collector receipts. Never exports source rows."""
import argparse
from datetime import date, datetime, timedelta, timezone
import json
from pathlib import Path
from zoneinfo import ZoneInfo

if __package__:
    from . import defense_learning as dl, trustworthy_public_review as tw
else:
    import defense_learning as dl
    import trustworthy_public_review as tw

CHECKS = {
    "watch-dawg.json": tw.review_watchdawg,
    "internet.json": tw.review_internet,
    "satellite_pixel.json": tw.review_goes,
    "surface_catalog.json": tw.review_catalog,
    "terrain.json": tw.review_terrain,
    "utility_aggregate.json": tw.review_utility,
    "regional-internet.json": tw.review_regional_internet,
}
GAPS = ("sema", "direct_local_utility", "atlas_ozarks", "cloudflare_radar_outages", "usgs_3dep")
INVALID = (ValueError, KeyError, TypeError, OSError, AttributeError, IndexError, OverflowError, RecursionError)


def require(ok):
    if not ok:
        raise ValueError("inconsistent evidence")


def same(a, b):
    # Equality alone would accept True in place of 1, or false in place of zero.
    return json.dumps(a, sort_keys=True, allow_nan=False) == json.dumps(b, sort_keys=True, allow_nan=False)


def read(root, name, manifest):
    doc, actual = tw.load_document(root / name)
    if manifest is not None:
        entry = manifest["files"][name]
        require(entry["retained_sha256"] == actual)
        actual = entry["original_sha256"]
        require(tw.raw_hash(actual))
        if name != "watch-dawg.json":
            require(actual == entry["retained_sha256"])
    return doc, actual


def notice_counts(doc, stamp):
    require(dl.comparable_prior(doc, stamp + timedelta(seconds=1)))
    notices = doc["notices"]
    today = stamp.astimezone(ZoneInfo("America/Los_Angeles")).date()
    recent, older = notices["windows"]
    latest = date.fromisoformat(notices["latest_in_scope"])
    require(1 <= (today - latest).days <= 30)
    require(latest <= date.fromisoformat(notices["latest_submission_all_sectors"]) < today)
    require(recent["total_notices"] + older["total_notices"] <= 1000)
    queue = []
    for key, control in dl.NOTICE_DRILLS.items():
        a, b = recent["types"].get(key, 0), older["types"].get(key, 0)
        if a >= 3 and a >= b + 2 and a * older["cyber_notices"] > b * recent["cyber_notices"]:
            queue.append({"notice_category":key, "recent":a, "previous":b, "review_drill":control})
    require(same(notices["review_queue"], queue))
    return {"status": "summary_consistent", "recent_cyber_filings": recent["cyber_notices"],
            "previous_cyber_filings": older["cyber_notices"], "drills_for_review": len(queue)}


def defense(doc, now, prior):
    stamp = tw.utc(doc["generated_at"])
    require(dl.SCHEMA == doc["schema"] and stamp and 0 <= (now-stamp).total_seconds() <= 21600)
    raw = tw.read_local(dl.CATALOG)
    require(tw.digest(raw) == doc["catalog_sha256"])
    day = stamp.astimezone(ZoneInfo("America/Los_Angeles")).date()
    history = dl.lessons(json.loads(raw), day)
    require(same(doc["historical"], history))
    result = {"catalog": "replayed", "cases": history["unique_cases_by_class"],
              "observations": {row["observed"]: len(row["cases"]) for row in history["drills"]},
              "controls_verified": False, "notices": {"status":"unavailable"},
              "corrections": {"status":"no_verified_comparison"}}
    if doc.get("status") == "reviewed":
        try:
            result["notices"] = notice_counts(doc, stamp)
        except INVALID:
            result["notices"] = {"status":"inconsistent"}
    if prior is not None:
        delta = dl.compare_lessons(doc, prior)
        if delta["status"] == "compared" and same(delta, doc.get("historical_change")):
            result["corrections"] = {
                "status":"replayed", "catalog_changed":delta["catalog_changed"],
                "added_support_links": sum(len(x["added_support"]) for x in delta["changes"]),
                "withdrawn_support_links": sum(len(x["withdrawn_support"]) for x in delta["changes"])}
        else:
            result["corrections"] = {"status":"unverified"}
    return result


def gap_record(name, row):
    if not row:
        return {"status":"unknown", "reason":"missing_stale_or_inconsistent", "collected_at_utc":None}
    s = row["summary"]
    met = row["coverage_status"] != "unavailable_or_incomplete"
    data = {}
    if name == "sema":
        sections = list(s["published_sections"].values())
        stale = any(x["freshness"] == "stale_snapshot" for x in sections)
        labels = {key for x in sections for key in x["documented_aggregates"]}
        data.update(targets=len(tw.UTILITY_TARGETS), numeric=len(labels), stale=stale,
                    recent_numeric=sum(len(x["documented_aggregates"]) for x in sections
                                       if x["freshness"] == "recent_snapshot"),
                    missing_labels=sorted(set(tw.UTILITY_TARGETS.values()) - labels),
                    oldest_conditions_utc=min((x["conditions_as_of_utc"] for x in sections), default=None))
        met = met and data["recent_numeric"] == data["targets"]
        reason = "stale_state_snapshot" if stale else "missing_state_values"
    elif name == "direct_local_utility":
        providers = sorted(s.get("verified_providers",{}))
        required = set(tw.UTILITY_TARGETS)
        met = met and required.issubset(providers)
        data.update(verified_providers=providers, verified_single_provider=len(providers)==1,
                    targets=len(required), verified_targets=len(required.intersection(providers)),
                    missing_providers=sorted(required.difference(providers)),
                    supplemental_providers=sorted(set(providers) - required),
                    no_verified_endpoint=s["no_verified_endpoint"],
                    secondary_counties=len(s["county_aggregator_context"]),
                    bulletin_indexes=len(s["provider_bulletin_indexes"]))
        reason = ("partial_provider_scope" if len(providers)>1 else
                  "single_provider_only" if providers else "direct_counts_unverified")
    elif name == "atlas_ozarks":
        n = s["sample_size"]
        data.update(local=n, required=10, shortfall=max(0,10-n) if n is not None else None,
                    wider_excluded=s["wider_context"]["sample_size"], snapshot=s["snapshot"])
        met = met and s["snapshot"] == "matched"
        reason = ("insufficient_local_sample" if n is not None and n < 10 else
                  "local_snapshot_" + s["snapshot"] if s["snapshot"] != "matched" else "local_sample_unavailable")
    elif name == "cloudflare_radar_outages":
        data.update(ioda_context="secondary_ioda_context" in s, public_csv=s["method"]=="public_csv")
        code = s.get("api_http_status")
        page = s.get("page_status")
        met = met and s["api_status"] == "retrieved" and s["method"] == "radar_api" and page == "bounded"
        reason = ("authorization_required" if s["api_status"] == "not_queried_auth_required" else
                  "authorization_denied" if code in (401,403) else "rate_limited" if code == 429 else
                  "page_limit_reached" if page == "limit_reached" else
                  "api_page_unverified" if page == "unverified" else "api_unavailable")
        data.update(api_http_status=code, page_status=page, complete_window=False)
    else:
        data.update(index_context="index_context" in s, bounded_records=s["catalog_records"] if met else None)
        if "grid_pages" in s:
            data.update(grid_pages=s["grid_pages"], distinct_grid_records=s["distinct_grid_records"])
        reason = "product_catalog_unavailable"
    return {"status":"documented" if met else "open", "reason":"bounded_evidence" if met else reason,
            "collected_at_utc":tw.iso(tw.utc(row["retrieved_at_utc"])), **data}


def media_source(row, social):
    """Resolve only configured sources. Untrusted strings never become output keys."""
    if social and "query" in row:
        query = row["query"]
        require(query in tw.SOCIAL_QUERIES and "platform" not in row)
        url = tw.PUBLIC_SEARCH + "?" + tw.urlencode({"q": query, "sort": "latest", "limit": tw.SOCIAL_LIMIT})
        require(row["url"] == url)
        return "bluesky_" + query.lower().replace(" ", "_"), False
    if social:
        require(row["platform"] == "mastodon.social" and row["url"] in tw.PUBLIC_TAGS)
        return "mastodon_" + tw.urlsplit(row["url"]).path.rsplit("/", 1)[1], True
    name = row["publisher"]
    url = tw.LOCAL_NEWS_FEEDS[name]
    if url in tw.NEWS_DISCOVERY:
        require(row["discovery_url"] == url and row["stage"] in ("discovery", "feed"))
        if row["stage"] == "feed":
            require(tw.raw_hash(row["discovery_sha256"]))
            url = tw.NEWS_DISCOVERY[url]
        else:
            require(row["status"] == "unavailable")
            require("discovery_sha256" not in row or tw.raw_hash(row["discovery_sha256"]))
    else:
        require(not {"discovery_url", "discovery_sha256", "stage"}.intersection(row))
    require(row["url"] == url)
    return name, False


def media_page(row, social, supplemental):
    """Check bounds and distinguish a usable page from an empty or partial sample."""
    total, matches = row["returned"], row["candidate_matches"]
    require(tw.raw_hash(row["response_sha256"]) and "http_code" not in row and "error_type" not in row)
    require(tw.valid_count(total) and tw.valid_count(matches) and matches <= total)
    if social:
        recent = row["recent_publications"]
        require(total <= tw.SOCIAL_LIMIT and tw.valid_count(recent) and matches <= recent <= total)
        require(row["more_pages"] is None if supplemental else type(row["more_pages"]) is bool)
        return recent > 0 and not row["more_pages"]
    if "article_receipts" in row or "feed_status" in row:
        require(row["publisher"] == "ky3_local" and row["feed_status"] == "html_instead_of_rss")
        stories = row["article_receipts"]
        require(isinstance(stories,list) and 1 <= len(stories) == total <= 3)
        require(all(tw.raw_hash(story["link_sha256"]) for story in stories)
                and len({story["link_sha256"] for story in stories}) == total)
        for story in stories:
            require(story["status"] in ("retrieved","unavailable"))
            if story["status"] == "retrieved":
                require(tw.raw_hash(story["response_sha256"]) and tw.utc(story["published_at"]))
        require(sum(x["status"]=="unavailable" for x in stories) == row["missing_publication"])
    examined, recent = row["examined"], row["recent_publications"]
    missing, rejected = row["missing_publication"], row["rejected_links"]
    require(all(tw.valid_count(n) for n in (examined, recent, missing, rejected)))
    require(examined == min(total, tw.NEWS_ITEM_LIMIT) and recent + missing <= examined
            and matches + rejected <= recent and row["truncated"] is (total > examined))
    return recent > 0 and not (missing or rejected or row["truncated"] or "article_receipts" in row)


def media_scope(scope, checked, social):
    require(tw.utc(scope["retrieved_at_utc"]) == checked)
    require(same(scope["verified_claims"], 0) and scope["independent_witness_count"] is None)
    rows = scope["query_receipts" if social else "publisher_receipts"]
    expected = len(tw.SOCIAL_QUERIES if social else tw.LOCAL_NEWS_FEEDS)
    require(isinstance(rows, list) and 0 < len(rows) <= expected + (len(tw.PUBLIC_TAGS) if social else 0))
    seen, failed, denied, matches = set(), [], {}, []
    requested, retrieved = [0, 0], [0, 0]
    partial = 0
    fresh_pages, no_recent = [], []
    for row in rows:
        key, extra = media_source(row, social)
        require(key not in seen)
        seen.add(key)
        requested[extra] += 1
        if row["status"] == "unavailable":
            code = row["http_code"]
            require(code is None or (type(code) is int and 300 <= code <= 599))
            require(isinstance(row["error_type"], str) and row["error_type"]
                    and "returned" not in row and "candidate_matches" not in row)
            require("response_sha256" not in row or tw.raw_hash(row["response_sha256"]))
            failed.append(key)
            if code in (401, 403, 429):
                denied[key] = code
        else:
            require(row["status"] == "retrieved")
            partial += not media_page(row, social, extra)
            if not social and "article_receipts" in row:
                require(sum(checked - timedelta(days=1) <= tw.utc(x["published_at"]) <= checked + timedelta(minutes=5)
                            for x in row["article_receipts"] if x["status"] == "retrieved") == row["recent_publications"])
            usable = row["recent_publications"] - (0 if social else row["rejected_links"])
            (fresh_pages if usable else no_recent).append(key)
            retrieved[extra] += 1
            matches.append(row["candidate_matches"])
    unique = scope["unique_candidates"]
    require(tw.valid_count(unique) and max(matches, default=0) <= unique <= sum(matches))
    require(isinstance(scope["candidates"], list) and len(scope["candidates"]) == unique)
    need_extra = len(tw.PUBLIC_TAGS) if social and requested[0] > retrieved[0] else 0
    require(requested[1] <= need_extra)
    missing = expected + need_extra - len(seen)
    require(scope["status"] == ("unavailable_or_incomplete" if failed else "bounded_sample"))
    reason = ("missing_receipts" if missing else "access_denied" if denied else
              "source_unavailable" if failed else "empty_or_partial_sample" if partial else "bounded_sample")
    return {"status": "documented" if reason == "bounded_sample" else "open", "reason": reason,
            "collected_at_utc": tw.iso(checked), "primary_requested": requested[0], "primary_retrieved": retrieved[0],
            "supplemental_requested": requested[1], "supplemental_retrieved": retrieved[1],
            "pages_with_recent_publications": sorted(fresh_pages), "no_recent_publications": sorted(no_recent),
            "missing_receipts": missing, "empty_or_partial_pages": partial, "unavailable": sorted(failed),
            "denied_codes": denied, "unique_candidates": unique}


def media_coverage(trust, now):
    """Summarize receipt consistency only. Never promote a candidate to a verified claim."""
    result = {}
    for name in ("public_social", "local_news"):
        try:
            checked = tw.utc(trust["reviewed_at_utc"])
            require(checked and 0 <= (now - checked).total_seconds() <= 21600)
            result[name] = media_scope(trust[name], checked, name == "public_social")
        except INVALID:
            result[name] = {"status": "unknown", "reason": "missing_stale_or_inconsistent",
                            "collected_at_utc": None, "primary_requested": None, "primary_retrieved": None,
                            "supplemental_requested": None, "supplemental_retrieved": None, "denied_codes": {}}
    return result


def review(root, now, prior_dir=None):
    root = Path(root)
    checks, rows = {}, {}
    manifest = None
    try:
        if (root/"manifest.json").exists():
            manifest = tw.load_document(root/"manifest.json")[0]
        trust, _ = read(root, "trustworthy.json", manifest)
        checked = tw.utc(trust["reviewed_at_utc"])
        require(trust["schema"] == "trust-worthy-public-evidence-review-v1"
                and trust["execution_kind"] == "standalone_read_only_review"
                and trust["public_release_approved"] is False and checked
                and 0 <= (now-checked).total_seconds() <= 21600)
        declared = {x["source_id"]: x for x in trust["source_reviews"]}
        require(len(declared) == len(trust["source_reviews"]))
    except INVALID:
        trust = None
    for name, reviewer in CHECKS.items():
        try:
            require(trust is not None)
            doc, digest = read(root, name, manifest)
            require(digest == trust["file_receipts"][name]["sha256"])
            observed = reviewer(doc, now)
            require(bool(observed))
            for row in observed:
                entry = declared[row["source_id"]]
                require(tw.utc(row["retrieved_at_utc"]) <= checked)
                require(all(row[k] == entry[k] for k in ("coverage_status","retrieved_at_utc","evidence_kind")))
                if manifest is None:
                    require(same(entry, row))
                # Older retained runs can have different summary fields. Always use
                # the recomputed facts, never untrusted summaries, in this report.
                require(entry["incident_claim_status"] == "unresolved" and entry["publication_approved"] is False)
            rows.update({r["source_id"]: r for r in observed})
            checks[name] = {"status":"consistent", "documented":sum(
                r["coverage_status"] != "unavailable_or_incomplete" for r in observed), "total":len(observed)}
        except INVALID:
            checks[name] = {"status":"unknown"}
    try:
        prior = tw.load_document(Path(prior_dir)/"defense-learning.json")[0] if prior_dir else None
    except INVALID:
        prior = None
    try:
        learning = defense(read(root, "defense-learning.json", manifest)[0], now, prior)
    except INVALID:
        learning = {"catalog":"unknown", "notices":{"status":"unknown"}}
    gaps = {name:gap_record(name, rows.get(name)) for name in GAPS}
    unresolved = [k for k, v in gaps.items() if v["status"] != "documented"]
    media = media_coverage(trust, now)
    media_gaps = [k for k, v in media.items() if v["status"] != "documented"]
    incomplete = (bool(unresolved or media_gaps) or any(c["status"] != "consistent" or c["documented"] != c["total"]
                                        for c in checks.values())
                  or learning["notices"]["status"] != "summary_consistent"
                  or learning.get("corrections", {}).get("status") == "unverified")
    return {"schema":"watch-dawg-sentinel-review/v1", "reviewed_at_utc":tw.iso(now),
            "status":"incomplete" if incomplete else "bounded_review",
            "gaps":gaps, "open_gaps":unresolved, "cross_checks":checks, "defense":learning,
            "media_coverage": media, "open_media_gaps": media_gaps,
            "infrastructure_all_clear": False, "public_release_approved":False,
            "limits":"Offline receipt consistency only. Verify ZIP provenance separately. Rechecking the same sources "
                     "does not corroborate incidents. WA filing totals are summary checks only. No protected system tested."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence-dir", type=Path, required=True)
    parser.add_argument("--prior-dir", type=Path, help="Verified prior learning receipt directory")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    data = review(args.evidence_dir, datetime.now(timezone.utc), args.prior_dir)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x") as out:
        json.dump(data, out, indent=2, sort_keys=True)
        out.write("\n")
    print("SENTINEL_REVIEW", data["status"], "open", len(data["open_gaps"]))


if __name__ == "__main__":
    main()
