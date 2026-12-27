import datetime as dt
import json
from pathlib import Path
import tempfile
import subprocess
import sys
import unittest
from scripts import gods_eye_nasa_eonet as nasa
from scripts import environment_catalog_fallback as fallback
from scripts.intelligence_common import load_snapshot
from scripts.watchdawg_cross_source import summarize

NOW = dt.datetime(2026,12,25,12,tzinfo=dt.timezone.utc)
MILLIS = int(NOW.timestamp()*1000)

def payload():
    return {'type':'FeatureCollection','metadata':{'count':1,'status':200,'generated':MILLIS},
            'features':[{'type':'Feature','id':'us123','properties':{'type':'earthquake','time':MILLIS,
            'url':'https://evil.test/x','title':'Test quake'},'geometry':{'type':'Point','coordinates':[-93.2,36.7,5]}}]}

def response(doc):
    return doc, json.dumps(doc).encode()

class FallbackTests(unittest.TestCase):
    def test_primary_empty_is_not_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            calls=[]
            def reader(fixture,url,ua):
                calls.append(url)
                return response({'events':[]})
            report=nasa.collect(tmp,now=NOW,reader=reader)
            self.assertEqual(len(calls),1)
            self.assertEqual(report['events'],[])
            self.assertEqual(report['fallback']['status'],'not_needed')

    def test_failure_retains_independent_receipt_and_null_primary(self):
        with tempfile.TemporaryDirectory() as tmp:
            def reader(fixture,url,ua):
                if url != fallback.URL:
                    raise OSError('unavailable')
                return response(payload())
            report=nasa.collect(tmp,now=NOW,reader=reader)
            self.assertIsNone(report['events'])
            self.assertEqual(report['collection_status'],'primary_failed')
            self.assertEqual(report['fallback']['event_count'],1)
            root=Path(tmp)
            primary=load_snapshot(next(root.glob('*-observations.json')))
            self.assertEqual(primary['raw_receipt_status'],'unavailable')
            alt=load_snapshot(next((root/'usgs-fallback').glob('*-observations.json')))
            self.assertEqual(alt['raw_sha256'],report['fallback']['raw_sha256'])
            self.assertEqual(alt['events'][0]['source']['name'],'USGS Earthquake Catalog')
            self.assertTrue(alt['events'][0]['ozarks_point_match'])
            self.assertNotIn('coordinates',alt['events'][0])
            self.assertNotIn('evil.test',alt['events'][0]['source']['url'])
            self.assertIsNone(summarize(None,None,primary)['nasa_eonet'])

    def test_both_fail_and_fixture_isolation(self):
        for fixture, expected_calls in [('offline',1),(None,2)]:
            with tempfile.TemporaryDirectory() as tmp:
                calls=[]
                def reader(f,url,ua):
                    calls.append(url)
                    return response({'bad':True})
                report=nasa.collect(tmp,fixture=fixture,now=NOW,reader=reader)
                self.assertEqual(len(calls),expected_calls)
                self.assertIsNone(report['events'])
                self.assertEqual(report['fallback']['status'],'not_attempted' if fixture else 'fallback_failed')
                self.assertTrue(load_snapshot(next(Path(tmp).glob('*-observations.json')))['raw_sha256'])

    def test_reject_stale_count_invalid_location_and_duplicate(self):
        for modify in [
            lambda d:d['metadata'].update(generated=MILLIS-3*3600000),
            lambda d:d['metadata'].update(count=2),
            lambda d:d['features'][0]['geometry'].update(coordinates=[True,37]),
            lambda d:(d['features'].append(d['features'][0]),d['metadata'].update(count=2)),
        ]:
            doc=payload()
            modify(doc)
            with self.assertRaises(ValueError):
                fallback.normalize(doc,NOW,nasa.point,nasa.in_bounds,nasa.MISSOURI,nasa.OZARKS)

    def test_non_earthquake_not_mislabeled(self):
        doc=payload()
        doc['features'][0]['properties']['type']='quarry blast'
        rows,_,excluded=fallback.normalize(doc,NOW,nasa.point,nasa.in_bounds,nasa.MISSOURI,nasa.OZARKS)
        self.assertEqual(rows,[])
        self.assertEqual(excluded,1)

    def test_coverage_audit_rejects_tampered_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            def reader(fixture,url,ua):
                if url != fallback.URL:
                    raise OSError('unavailable')
                return response(payload())
            nasa.collect(root/'gods-eye',now=NOW,reader=reader)
            script=Path(__file__).resolve().parents[1]/'scripts/watchdawg_cross_source.py'
            cmd=[sys.executable,str(script),'--root',tmp]
            subprocess.run(cmd,check=True,capture_output=True)
            audit=json.loads((root/'intelligence/cross-source-coverage.json').read_text())
            self.assertIsNone(audit['summary']['nasa_eonet'])
            self.assertEqual(audit['summary']['fallback']['event_count'],1)
            raw=next((root/'gods-eye/usgs-fallback').glob('*-raw.json'))
            raw.write_bytes(b'changed')
            self.assertNotEqual(subprocess.run(cmd,capture_output=True).returncode,0)

    def test_cli_keeps_nonzero_when_backup_succeeds(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            raw = payload()
            generated = int(dt.datetime.now(dt.timezone.utc).timestamp() * 1000)
            raw['metadata']['generated'] = generated
            raw['features'][0]['properties']['time'] = generated
            with patch('sys.argv', ['eonet','--output-dir',tmp]), \
                 patch.object(nasa,'read_feed',side_effect=[TimeoutError(),TimeoutError(),TimeoutError(),TimeoutError(),response(raw)]) as get, \
                 patch.object(nasa.time,'sleep'), patch('builtins.print'):
                with self.assertRaises(SystemExit) as failure:
                    nasa.main()
            self.assertEqual(failure.exception.code, 1)
            self.assertEqual(get.call_count, 5)
            self.assertEqual(get.call_args.args[1],fallback.URL)
            receipt=json.loads(next(Path(tmp).glob('*-nasa-transport-receipt.json')).read_text())
            self.assertEqual(receipt['attempt_count'],4)
            self.assertEqual(receipt['status'],'failed')
            self.assertEqual(receipt['fallback']['event_count'],1)
            self.assertIsNone(receipt['event_count'])

    def test_cannot_mix_live_and_fixture(self):
        with tempfile.TemporaryDirectory() as tmp, self.assertRaises(ValueError):
            nasa.collect(tmp,fallback_fixture="no-network")
