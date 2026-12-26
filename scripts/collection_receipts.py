"""Recheck the three transient collections and export only aggregate receipts."""
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from scripts import intelligence_common as evidence
from scripts import gods_eye_nasa_eonet as nasa
from scripts import skywatch_evidence_review as reviewer
from scripts import skywatch_noaa_ingest as noaa

MO = 'https://api.weather.gov/alerts/active?area=MO'
ERRORS = (ValueError, TypeError, OSError, KeyError, IndexError, AttributeError, OverflowError, RecursionError)


def require(condition):
    if not condition:
        raise ValueError('collection receipt mismatch')


def inspect_file(directory, pattern):
    paths = list(directory.glob(pattern))
    require(len(paths) == 1)
    data = evidence.read_local_bytes(paths[0])
    return json.loads(data), {'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()}


def snapshot(folder, source, key, normalize):
    doc, manifest = inspect_file(folder, '*-observations.json')
    require(doc.get('source') == source and doc.get('public_release_approved') is False)
    stamp = evidence.timestamp(doc.get('retrieved_at'))
    require(stamp and isinstance(doc.get(key), list))
    raw, body = inspect_file(folder, '*-raw.json')
    require(body['sha256'] == doc['raw_sha256'] and
            doc['raw_file'] == next(folder.glob('*-raw.json')).name)
    require(normalize(raw, doc['retrieved_at']) == doc[key])
    return doc, {'status': 'verified_on_runner', 'source': source,
                 'retrieved_at': stamp.isoformat(), 'records': len(doc[key]),
                 'snapshot': manifest, 'raw': body}


def verify_groups(root):
    root = Path(root)
    groups = {}
    noaa_doc = None
    try:
        noaa_doc, groups['noaa'] = snapshot(root/'skywatch-mo', MO, 'observations', noaa.normalize)
    except ERRORS:
        groups['noaa'] = {'status': 'missing_or_invalid', 'source': MO}
    try:
        result, meta = inspect_file(root/'tw-review', '*-evidence-review.json')
        require(noaa_doc is not None and result == reviewer.review(noaa_doc))
        groups['original-noaa-review'] = {
            'status': 'replayed_on_runner', 'review': meta, 'source': MO,
            'source_snapshot_sha256': result['source_snapshot_sha256'],
            'records': len(result['records']), 'source_raw': groups['noaa']['raw'],
            'source_manifest': groups['noaa']['snapshot'],
            'source_documented': sum(r['review_status'] == 'source_documented' for r in result['records'])}
    except ERRORS:
        groups['original-noaa-review'] = {'status': 'missing_or_invalid', 'source': MO}
    folder = root/'gods-eye'
    try:
        transport, meta = inspect_file(folder, '*-nasa-transport-receipt.json')
        _, exported = inspect_file(root/'evidence', 'eonet_transport.json')
        require(meta == exported and transport.get('mode') == 'live')
        require(transport['source'] == nasa.BASE + '?status=open&limit=100')
        require(transport['attempt_count'] == len(transport['attempts']) and 1 <= transport['attempt_count'] <= 3)
        if transport['status'] == 'successful':
            doc, summary = snapshot(folder, nasa.BASE, 'events', nasa.normalize)
            require(doc['collection_mode'] == 'live' and doc['collection_status'] == 'primary_collected_unverified')
            require(transport['exit_code'] == 0 and transport['raw_sha256'] == doc['raw_sha256']
                    and transport['event_count'] == len(doc['events']) and doc['fallback']['status'] == 'not_needed')
        else:
            doc, manifest = inspect_file(folder, '*-observations.json')
            require(transport['status'] == 'failed' and transport['exit_code'] == 1
                    and transport['event_count'] is None and doc['events'] is None
                    and doc['collection_mode'] == 'live' and doc['collection_status'] == 'primary_failed'
                    and doc['source'] == nasa.BASE and doc['public_release_approved'] is False)
            summary = {'status': 'primary_failed', 'records': None, 'source': nasa.BASE,
                       'snapshot': manifest, 'raw': None}
            if doc.get('raw_sha256') is not None:
                _, body = inspect_file(folder, '*-raw.json')
                require(body['sha256'] == doc['raw_sha256'] == transport['raw_sha256'])
                summary['raw'] = body
            else:
                require(transport['raw_sha256'] is None and not list(folder.glob('*-raw.json')))
            alt = doc['fallback']
            require(alt == transport['fallback'])
            if alt['status'] == 'fallback_collected_unverified':
                def replay(raw, stamp):
                    return nasa.fallback.normalize(raw, evidence.timestamp(stamp), nasa.point,
                                                   nasa.in_bounds, nasa.MISSOURI, nasa.OZARKS)[0]
                backup, backup_receipt = snapshot(folder/'usgs-fallback', nasa.fallback.URL, 'events', replay)
                require(backup['collection_mode'] == 'live' and backup['collection_status'] == alt['status']
                        and backup['raw_sha256'] == alt['raw_sha256'] and backup['raw_file'] == alt['raw_file']
                        and backup['retrieved_at'] == alt['retrieved_at'] and len(backup['events']) == alt['event_count'])
                summary['earthquake_only'] = backup_receipt
            else:
                require(alt['status'] == 'fallback_failed' and alt['event_count'] is None)
                summary['earthquake_only'] = {'status': 'fallback_failed', 'records': None}
        summary['transport'] = meta
        groups['nasa-eonet'] = summary
    except ERRORS:
        groups['nasa-eonet'] = {'status': 'missing_or_invalid', 'source': nasa.BASE}
    return groups


def export(root, run_id, attempt, sha):
    groups = verify_groups(root)
    dest = Path(root)/'evidence'
    dest.mkdir(exist_ok=True)
    for name, info in groups.items():
        receipt = dict(info, schema='watch-dawg-collection-receipt/v1', group=name,
                       run_id=str(run_id), run_attempt=int(attempt), commit=sha,
                       generated_at=datetime.now(timezone.utc).isoformat(),
                       raw_payload_exported=False, publication_approved=False)
        (dest/(name+'-receipt.json')).write_text(json.dumps(receipt, indent=2)+'\n')
        print('COLLECTION_RECEIPT', name, info['status'])
    return all(info['status'] in ('verified_on_runner','replayed_on_runner') for info in groups.values())


if __name__ == '__main__':
    import os
    raise SystemExit(0 if export(os.environ['RUNNER_TEMP'], os.environ['GITHUB_RUN_ID'],
                                os.environ['GITHUB_RUN_ATTEMPT'], os.environ['GITHUB_SHA']) else 1)
