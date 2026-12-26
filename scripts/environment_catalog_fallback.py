"""Independent, earthquake-only fallback; never substitute for full EONET coverage."""
import datetime as dt
import hashlib
import re

try:
    from intelligence_common import trusted_url
except ModuleNotFoundError:
    from scripts.intelligence_common import trusted_url

URL = 'https://earthquake.usgs.gov/earthquakes/feed/v1.0/summary/all_day.geojson'
COVERAGE = 'USGS past-day earthquake catalog only; not equivalent to NASA EONET; other hazards unavailable'


def milliseconds(value):
    if type(value) is not int:
        raise ValueError('Expected integer epoch milliseconds')
    try:
        return dt.datetime.fromtimestamp(value / 1000, dt.timezone.utc)
    except (OSError, ValueError, OverflowError) as exc:
        raise ValueError('Invalid epoch milliseconds') from exc


def normalize(doc, now, point, in_bounds, missouri, ozarks):
    if not isinstance(doc, dict) or doc.get('type') != 'FeatureCollection':
        raise ValueError('Expected USGS FeatureCollection')
    meta, features = doc.get('metadata'), doc.get('features')
    if (not isinstance(meta, dict) or not isinstance(features, list)
            or type(meta.get('count')) is not int or meta['count'] != len(features)
            or meta.get('status') != 200):
        raise ValueError('Invalid USGS metadata or feature count')
    generated = milliseconds(meta.get('generated'))
    if not now - dt.timedelta(hours=2) <= generated <= now + dt.timedelta(minutes=5):
        raise ValueError('USGS catalog stale or future-dated')
    rows, seen, excluded = [], set(), 0
    for f in features:
        if not isinstance(f, dict) or f.get('type') != 'Feature':
            raise ValueError('Invalid USGS feature')
        ident, props = f.get('id'), f.get('properties')
        if (not isinstance(ident, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,128}', ident)
                or ident in seen or not isinstance(props, dict)):
            raise ValueError('Invalid or duplicate USGS event')
        seen.add(ident)
        if not isinstance(props.get('type'), str) or not props['type']:
            raise ValueError('Missing USGS event type')
        if props['type'] != 'earthquake':
            excluded += 1
            continue
        event = milliseconds(props.get('time'))
        location = point(f.get('geometry'))
        if location is None or not generated - dt.timedelta(hours=24, minutes=5) <= event <= generated + dt.timedelta(minutes=5):
            raise ValueError('Invalid USGS event location or time')
        link = props.get('url')
        if not trusted_url(link, ('earthquake.usgs.gov',), '/earthquakes/eventpage/'):
            link = 'https://earthquake.usgs.gov/earthquakes/eventpage/' + ident
        rows.append({'id': hashlib.sha256(('USGS:' + ident).encode()).hexdigest(),
                     'external_id': ident, 'title': str(props.get('title') or 'Earthquake')[:300],
                     'event_dates': [event.isoformat()], 'categories': ['Earthquakes'],
                     'source': {'name': 'USGS Earthquake Catalog', 'url': link},
                     'missouri_point_match': in_bounds(location, missouri),
                     'ozarks_point_match': in_bounds(location, ozarks),
                     'evidence_status': 'cataloged_not_independently_verified',
                     'publication_approved': False})
    return rows, generated.isoformat(), excluded
