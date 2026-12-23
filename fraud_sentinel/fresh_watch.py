"""One month-to-date USAspending sample per invocation. No cache or local ledger input."""
import argparse
from datetime import date, datetime, timezone
import json
import os
import sys
from urllib.request import urlopen
from zoneinfo import ZoneInfo

from . import paged_review, transactions, usaspending


def window(now=None):
    today = (now or datetime.now(timezone.utc)).astimezone(ZoneInfo("America/Chicago")).date()
    return today.replace(day=1).isoformat(), today.isoformat()


def fresh_open(request, **kwargs):
    request.add_header("Cache-Control", "no-cache, no-store")
    request.add_header("Pragma", "no-cache")
    return urlopen(request, **kwargs)


def award_search(start, end, limit):
    return usaspending.collect(start, end, limit=limit,
                               fetcher=lambda body: usaspending.fetch(body, opener=fresh_open))


def get_page(body):
    return transactions.fetch_history(body, opener=fresh_open)


def live(start, end, search=award_search, fetch=get_page):
    since, until = date.fromisoformat(start), date.fromisoformat(end)
    started = datetime.now(timezone.utc).isoformat()
    pages = {}
    def capture(body):
        raw = fetch(body)
        pages.setdefault(body["award_id"], []).append(raw)
        return raw
    review = paged_review.investigate(start, end, award_limit=3, page_size=50, max_pages=3,
                                      award_fetcher=search, transaction_fetcher=capture)
    if review["failures"]:
        if all(msg.startswith(("HTTPError:", "URLError:", "OSError:", "TimeoutError:",
                               "ConnectionError:", "ConnectionResetError:"))
               for msg in review["failures"].values()):
            raise OSError("history source unavailable")
        raise ValueError("inconsistent or invalid history response; review before use")
    if review["allegations"] or review["automatic_submission"]:
        raise ValueError("unexpected action")
    rows = []
    seen_awards = set()
    for case in review["review_cases"]:
        aid = case["award_id"]
        if not aid or aid in seen_awards or not aid.startswith("CONT_AWD_"):
            raise ValueError("invalid or repeated award")
        seen_awards.add(aid)
        distinct = {}
        repeated = set()
        raw_count = 0
        histories = [transactions.normalize_history(p, aid, 50) for p in pages[aid]]
        if [p["response_sha256"] for p in histories] != case["page_response_sha256"]:
            raise ValueError("page evidence mismatch")
        for page in histories:
            for tx in page["transactions"]:
                tid = tx["transaction_id"]
                raw_count += 1
                if tid in distinct:
                    if distinct[tid]["sha256"] != tx["sha256"]:
                        raise ValueError("conflicting transaction content")
                    repeated.add(tid)
                distinct[tid] = tx
        if len(distinct) != case["transactions_examined"]:
            raise ValueError("record count mismatch")
        dates = {}
        unknown = 0
        for tid, tx in distinct.items():
            try:
                d = date.fromisoformat(tx["action_date"])
            except (TypeError, ValueError):
                unknown += 1
            else:
                dates[tid] = d
        in_window = {tid for tid, d in dates.items() if since <= d <= until}
        rows.append(dict(award=aid, pages=len(histories), history_complete=case["history_complete"],
                         received=raw_count, distinct=len(distinct), in_window=len(in_window),
                         older=sum(d < since for d in dates.values()),
                         later=sum(d > until for d in dates.values()), undated=unknown,
                         repeated_ids=len(repeated), repeated_in_window=len(repeated & in_window),
                         page_sha256=case["page_response_sha256"]))
    if len(rows) > 3:
        raise ValueError("unexpected response size")
    return dict(start=start, end=end, run_id=os.getenv("GITHUB_RUN_ID", "local"),
                attempt=os.getenv("GITHUB_RUN_ATTEMPT", "1"), started_at=started,
                collected_at=datetime.now(timezone.utc).isoformat(), source=transactions.URL,
                search_sha256=review["award_search_sha256"], more_awards=review["award_sample_has_more"],
                source_failures=0, rows=rows, scope="bounded_obligation_records_only")


def run(direct=live, fallback=None, *, direct_only=False):
    start, end = window()
    try:
        return direct(start, end)
    except OSError:
        if direct_only or os.getenv("GITHUB_ACTIONS"):
            raise
        if fallback is None:
            from .github_fallback import fetch_fresh as fallback
        print("Direct source unavailable. Requesting a fresh GitHub run.", file=sys.stderr)
        return fallback(start, end)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--direct-only", action="store_true", help="Never start a GitHub run")
    args = parser.parse_args()
    try:
        result = run(direct_only=args.direct_only)
    except (OSError, ValueError, TypeError, KeyError, RuntimeError) as exc:
        print("No fresh verified sample. Coverage unavailable.", type(exc).__name__, file=sys.stderr)
        return 1
    print("FRAUDWATCH_RESULT " + json.dumps(result, separators=(",", ":"), sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
