#!/usr/bin/env python3
"""God's Eye v0.1: NASA EONET natural-event catalog, not direct satellite detection."""
import argparse
import errno
import time
from http.client import HTTPException
from urllib.error import HTTPError, URLError
import datetime as dt
import hashlib
import re
import html
import json
import os
import uuid
from pathlib import Path
from urllib.parse import urlencode

try:
    from intelligence_common import read_feed, fetch_json, save_snapshot, timestamp, trusted_url
    import environment_catalog_fallback as fallback
except ModuleNotFoundError:
    from scripts.intelligence_common import read_feed, fetch_json, save_snapshot, timestamp, trusted_url
    from scripts import environment_catalog_fallback as fallback

BASE="https://eonet.gsfc.nasa.gov/api/v3/events"
USER_AGENT="Watch-Dawg-Gods-Eye/0.1 (public-source research; bobsome1.com)"
# Approximate geographic bounds, not private site coordinates.
MISSOURI=(-95.8,35.9,-89.1,40.7)
OZARKS=(-94.8,35.5,-91.0,38.5)

RETRY_DELAYS=(10.0, 25.0, 45.0)
MAX_ATTEMPTS=1+len(RETRY_DELAYS)
MAX_RETRY_AFTER=60
RETRY_HTTP={429,500,502,503,504}
RETRY_ERRNO={errno.ENETUNREACH,errno.ETIMEDOUT,errno.ECONNRESET,errno.EHOSTUNREACH}

def utc_now():
    return dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00","Z")

def retryable(error):
    # HTTPError is a subclass of URLError: test it first. Do not retry
    # denials, redirects, malformed JSON, TLS or unknown transport errors.
    if isinstance(error, HTTPError):
        return error.code in RETRY_HTTP
    if isinstance(error, URLError):
        reason=error.reason
        return isinstance(reason, TimeoutError) or (isinstance(reason, OSError) and reason.errno in RETRY_ERRNO)
    return isinstance(error, TimeoutError) or (isinstance(error, OSError) and error.errno in RETRY_ERRNO)

def error_details(error):
    details={"error_type":type(error).__name__}
    if isinstance(error, HTTPError):
        details["http_status"]=error.code
    elif isinstance(error, URLError):
        details["reason_type"]=type(error.reason).__name__
        if isinstance(error.reason, OSError):
            details["errno"]=error.reason.errno
    elif isinstance(error, OSError):
        details["errno"]=error.errno
    return details

def retry_delay(error, attempt):
    delay=RETRY_DELAYS[attempt-1]
    if isinstance(error, HTTPError) and error.headers is not None:
        after=error.headers.get("Retry-After")
        if after is not None:
            # Honor a bounded numeric Retry-After. Leave longer/date-form
            # provider delays for a subsequent scheduled collection.
            try:
                seconds=int(after)
            except (TypeError, ValueError):
                return None
            if not 0<=seconds<=MAX_RETRY_AFTER:
                return None
            delay=max(delay,float(seconds))
    return delay

def read_with_retry(fixture, url, attempts):
    cap=1 if fixture is not None else MAX_ATTEMPTS
    for attempt in range(1,cap+1):
        row={"attempt":attempt,"started_at":utc_now()}
        attempts.append(row)
        try:
            data,raw=read_feed(fixture,url,USER_AGENT)
        except Exception as exc:
            row.update(status="failed",finished_at=utc_now(),**error_details(exc))
            eligible=fixture is None and retryable(exc)
            row["retryable"]=eligible
            delay=retry_delay(exc,attempt) if eligible and attempt<cap else None
            if delay is None:
                row["retry_performed"]=False
                raise
            row.update(retry_performed=True,retry_delay_seconds=delay)
            time.sleep(delay)
        else:
            row.update(status="retrieved",finished_at=utc_now())
            return data,raw

def retain_transport_receipt(folder, receipt):
    # Separate from the paired observations/raw files; do not overwrite
    # earlier receipts even when the same output directory is reused.
    stamp=dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    folder.mkdir(parents=True,exist_ok=True,mode=0o700)
    path=folder/(stamp+"-"+uuid.uuid4().hex+"-nasa-transport-receipt.json")
    raw=(json.dumps(receipt,indent=2)+"\n").encode("utf-8")
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,"wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    return path

def fetch(limit=100):
    url=BASE+"?"+urlencode({"status":"open","limit":limit})
    return fetch_json(url, USER_AGENT)[0]

def valid_link(url):
    return trusted_url(url, ("eonet.gsfc.nasa.gov", "earthobservatory.nasa.gov"))

def point(geometry):
    if not isinstance(geometry,dict) or geometry.get("type")!="Point":
        return None
    xy=geometry.get("coordinates")
    if not isinstance(xy,list) or len(xy)<2:
        return None
    if any(isinstance(v, bool) or not isinstance(v, (int, float)) for v in xy[:2]):
        return None
    try:
        lon,lat=float(xy[0]),float(xy[1])
    except (ValueError,TypeError,OverflowError):
        return None
    return (lon,lat) if -180<=lon<=180 and -90<=lat<=90 else None

def in_bounds(p,bounds):
    return p is not None and bounds[0]<=p[0]<=bounds[2] and bounds[1]<=p[1]<=bounds[3]

def normalize(doc,retrieved):
    if not isinstance(doc,dict) or not isinstance(doc.get("events"),list):
        raise ValueError("Expected NASA EONET events array")
    out=[]
    seen=set()
    for e in doc["events"]:
        if not isinstance(e,dict) or not isinstance(e.get("id"),str):
            continue
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", e["id"]) or e["id"] in seen:
            continue
        seen.add(e["id"])
        geom=e.get("geometry")
        geom=geom if isinstance(geom,list) else []
        categories=e.get("categories")
        categories=categories if isinstance(categories,list) else []
        points=[p for p in (point(g) for g in geom) if p is not None]
        cats=[str(c.get("title") or "") for c in categories if isinstance(c,dict)]
        link=e.get("link")
        if not valid_link(link):
            link=BASE+"/"+e["id"]
        out.append({"id":hashlib.sha256(("NASA-EONET:"+e["id"]).encode()).hexdigest(),
            "external_id":e["id"],"title":str(e.get("title") or "Untitled")[:300],
            "categories":cats,"source":{"name":"NASA EONET","url":link,
                "license_status":"review_required", "license_reference":"https://eonet.gsfc.nasa.gov/what-is-eonet"},
            "event_dates":[g["date"] for g in geom if isinstance(g,dict) and timestamp(g.get("date"))],
            "missouri_event_dates":[g["date"] for g in geom if isinstance(g,dict)
                and in_bounds(point(g),MISSOURI) and timestamp(g.get("date"))],
            "retrieved_at":retrieved,"geometry_type":"Point" if points else "unsupported_or_missing",
            "missouri_point_match":any(in_bounds(p,MISSOURI) for p in points),
            "ozarks_point_match":any(in_bounds(p,OZARKS) for p in points),
            "coordinates_in_private_output":False,
            "evidence_status":"cataloged_not_independently_verified","publication_approved":False})
    return out

def render(records,stamp):
    sorted_records=sorted(records,key=lambda x:(not x["ozarks_point_match"],not x["missouri_point_match"],x["title"]))
    p=['<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Gods Eye NASA EONET</title><style>body{font:16px system-ui;background:#101c29;color:#f2f6fc;max-width:900px;margin:auto;padding:22px}section,header{background:#203245;padding:20px;border-radius:12px;margin:12px 0}a{color:#9cddff}li{margin:12px 0}</style></head><body>',
       '<header><h1>God\'s Eye — NASA Natural Events</h1><p>PRIVATE DRAFT · NASA EONET catalog · First 100 open events, not exhaustive · Not direct satellite-image analysis</p><p>Snapshot: '+html.escape(stamp)+'</p></header>',
       '<section><h2>'+str(len(records))+' catalog events</h2><p>Missouri point matches: '+str(sum(x["missouri_point_match"] for x in records))+' · Ozarks point matches: '+str(sum(x["ozarks_point_match"] for x in records))+'</p></section>',
       '<section><h2>Source-linked events</h2><ul>']
    for r in sorted_records:
        if not isinstance(r.get("source"),dict) or not valid_link(r["source"].get("url")):
            continue
        tag="OZARKS REVIEW · " if r["ozarks_point_match"] else ("MISSOURI REVIEW · " if r["missouri_point_match"] else "")
        p.append('<li>'+tag+html.escape(r["title"])+' · '+html.escape(", ".join(r["categories"]))+
                 ' · <a rel="noopener noreferrer" href="'+html.escape(r["source"]["url"],quote=True)+'">NASA event record</a></li>')
    p.append('</ul></section><section><p>EONET is a curated natural-event catalog, not a comprehensive live wildfire-detection feed or proof of satellite detection. Geographic point matches are approximate and exclude non-point geometries. No private archaeological coordinates are used or published. Human corroboration required.</p></section></body></html>')
    return "".join(p)

def failure_snapshot(folder, report, data=None, raw=None):
    # Retain rejected response bytes if available; never fabricate raw evidence.
    if raw is not None:
        return save_snapshot(folder, data, report, raw)
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    report = dict(report, public_release_approved=False, raw_receipt_status="unavailable")
    tag = dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%S%fZ') + '-' + uuid.uuid4().hex
    target = folder / (tag + '-observations.json')
    temp = folder / ('.' + target.name + '.tmp')
    with os.fdopen(os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'w') as stream:
        json.dump(report, stream, indent=2)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temp, target)
    return report


SOURCE_ERRORS = (OSError, HTTPException, ValueError, TypeError, RuntimeError)


def collect_usgs(folder, now, fixture=None, reader=None):
    """Keep the independent catalog and source attribution separate."""
    doc = raw = None
    report = {'source': fallback.URL, 'coverage': fallback.COVERAGE,
              'collection_mode': 'fixture' if fixture is not None else 'live'}
    try:
        doc, raw = (reader or read_feed)(fixture, fallback.URL, USER_AGENT)
        observed = now or dt.datetime.now(dt.timezone.utc)
        rows, generated, excluded = fallback.normalize(doc, observed, point, in_bounds, MISSOURI, OZARKS)
    except SOURCE_ERRORS as exc:
        report.update(events=None, collection_status='fallback_failed',
                      source_failure=type(exc).__name__, failure_details=error_details(exc),
                      retrieved_at=None, finished_at=utc_now())
        receipt = failure_snapshot(folder, report, doc, raw)
    else:
        report.update(events=rows, collection_status='fallback_collected_unverified',
                      retrieved_at=observed.isoformat(), catalog_generated_at=generated,
                      non_earthquake_excluded=excluded)
        receipt = save_snapshot(folder, doc, report, raw)
    return {'status': receipt['collection_status'], 'coverage': fallback.COVERAGE,
            'source': fallback.URL, 'retrieved_at': receipt['retrieved_at'],
            'catalog_generated_at': receipt.get('catalog_generated_at'),
            'event_count': len(receipt['events']) if receipt['events'] is not None else None,
            'raw_file': receipt.get('raw_file'), 'raw_sha256': receipt.get('raw_sha256'),
            'source_failure': receipt.get('source_failure'), 'failure_details': receipt.get('failure_details')}


def collect(folder, *, fixture=None, fallback_fixture=None, now=None, reader=None, transport=None):
    if fallback_fixture is not None and fixture is None:
        raise ValueError('Fallback fixture requires an offline primary fixture')
    folder = Path(folder)
    url = BASE + '?' + urlencode({'status': 'open', 'limit': 100})
    mode = 'fixture' if fixture is not None else 'live'
    transport = transport if transport is not None else {}
    transport.update(schema='watch-dawg-nasa-eonet-transport/v1', source=url, mode=mode,
                     started_at=utc_now(), attempts=[], coverage='Catalog retrieval only')
    data = raw = None
    try:
        if reader is None:
            data, raw = read_with_retry(fixture, url, transport['attempts'])
        else:
            data, raw = reader(fixture, url, USER_AGENT)
        stamp = now.isoformat() if now else utc_now()
        records = normalize(data, stamp)
        if len(records) != len(data['events']):
            raise ValueError('NASA catalog contains rejected or duplicate records')
    except SOURCE_ERRORS as exc:
        transport.update(status='failed', exit_code=1, **error_details(exc))
        report = {'source': BASE, 'request_url': url, 'retrieved_at': None,
                  'events': None, 'collection_status': 'primary_failed',
                  'source_failure': type(exc).__name__, 'failure_details': error_details(exc),
                  'coverage': 'NASA catalog unavailable', 'collection_mode': mode,
                  'fallback': {'status': 'not_attempted', 'coverage': fallback.COVERAGE}}
        if fixture is None or fallback_fixture is not None:
            report['fallback'] = collect_usgs(folder / 'usgs-fallback', now, fallback_fixture, reader)
        report['finished_at'] = utc_now()
        result = failure_snapshot(folder, report, data, raw)
        (folder / 'nasa-dashboard.html').write_text(
            '<h1>NASA EONET unavailable</h1><p>Primary collection failed. Event count unknown.</p><p>'
            + html.escape(report['fallback']['status'] + ' · ' + fallback.COVERAGE) + '</p>', encoding='utf-8')
    else:
        result = save_snapshot(folder, data, {'source': BASE, 'request_url': url, 'retrieved_at': stamp,
                               'events': records, 'collection_status': 'primary_collected_unverified',
                               'collection_mode': mode,
                               'coverage': 'open events only, first 100 catalog records, not exhaustive',
                               'fallback': {'status': 'not_needed'}}, raw)
        (folder / 'nasa-dashboard.html').write_text(render(records, stamp), encoding='utf-8')
        transport.update(status='successful', exit_code=0)
    transport.update(fallback=result['fallback'], raw_sha256=result.get('raw_sha256'),
                     event_count=len(result['events']) if result['events'] is not None else None)
    return result


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--fixture')
    ap.add_argument('--fallback-fixture')
    ap.add_argument('--output-dir', default='local-data/gods-eye')
    args = ap.parse_args()
    if args.fallback_fixture and not args.fixture:
        ap.error('--fallback-fixture requires --fixture')
    folder = Path(args.output_dir)
    transport = {}
    try:
        report = collect(folder, fixture=args.fixture, fallback_fixture=args.fallback_fixture,
                         transport=transport)
    except Exception as exc:
        transport.update(status='failed', exit_code=1, collection_error=error_details(exc))
        raise
    finally:
        transport.update(finished_at=utc_now(), attempt_count=len(transport.get('attempts', [])))
        try:
            retain_transport_receipt(folder, transport)
        except Exception as exc:
            transport.update(status='failed', exit_code=1, receipt_write_failure=error_details(exc))
            raise
        finally:
            print('NASA_EONET_TRANSPORT', json.dumps(transport, sort_keys=True), flush=True)
    print('Collection status:', report['collection_status'])
    print('NASA EONET events:', transport['event_count'])
    print('Public release approved: NO')
    if transport['exit_code']:
        raise SystemExit(transport['exit_code'])


if __name__ == '__main__':
    main()
