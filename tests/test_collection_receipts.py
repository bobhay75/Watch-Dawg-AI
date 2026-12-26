import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch
from scripts import collection_receipts as cr
from scripts import trustworthy_public_review as tw
from scripts import watch_dawg_utility_aggregate as utility

NOW = datetime(2026, 12, 17, 8, 0, tzinfo=timezone.utc)


class CollectionReceiptTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        (self.root/'tw-review').mkdir()
        (self.root/'evidence').mkdir()
        raw = {'features': [], 'secret': 'never exported'}
        doc = cr.evidence.save_snapshot(self.root/'skywatch-mo', raw, {
            'source': cr.MO, 'retrieved_at': NOW.isoformat(), 'observations': []})
        self.review = self.root/'tw-review/latest-evidence-review.json'
        self.review.write_text(json.dumps(cr.reviewer.review(doc)))

    def collect(self, responses):
        target = self.root/'gods-eye'
        with patch.object(cr.nasa, 'read_feed', side_effect=responses), patch('builtins.print'), \
             patch('sys.argv',['eonet','--output-dir', str(target)]):
            try:
                cr.nasa.main()
            except SystemExit as error:
                self.assertEqual(error.code,1)
        receipt = next(target.glob('*-nasa-transport-receipt.json'))
        (self.root/'evidence/eonet_transport.json').write_bytes(receipt.read_bytes())

    def export(self):
        return cr.export(self.root, 123, 1, 'a'*40)

    def test_replay_and_minimal_receipts(self):
        doc = {'events':[{'id':'a','title':'never exported'}]}
        self.collect([(doc,json.dumps(doc).encode())])
        self.assertTrue(self.export())
        group_files = list((self.root/'evidence').glob('*-receipt.json'))
        self.assertEqual(len(group_files),3)
        for file in group_files:
            self.assertNotIn('never exported',file.read_text())
            self.assertFalse(json.loads(file.read_text())['raw_payload_exported'])
        self.review.write_text('{}')
        self.assertFalse(self.export())
        self.assertEqual(cr.verify_groups(self.root)['original-noaa-review']['status'],'missing_or_invalid')

    def test_replay_detects_corrupt_underlying_bytes(self):
        self.collect([({'events':[]},b'{"events":[]}')])
        next((self.root/'skywatch-mo').glob('*-raw.json')).write_bytes(b'{}')
        groups = cr.verify_groups(self.root)
        self.assertEqual(groups['noaa']['status'],'missing_or_invalid')
        self.assertEqual(groups['original-noaa-review']['status'],'missing_or_invalid')
        self.assertEqual(groups['nasa-eonet']['status'],'verified_on_runner')
        (self.root/'evidence/eonet_transport.json').write_text('{}')
        self.assertEqual(cr.verify_groups(self.root)['nasa-eonet']['status'],'missing_or_invalid')

    def test_backup_receipt_preserves_primary_failure(self):
        doc = {'type':'FeatureCollection','metadata':{'generated':int(datetime.now(timezone.utc).timestamp()*1000),
               'status':200,'count':0},'features':[]}
        self.collect([OSError(),(doc,json.dumps(doc).encode())])
        self.assertFalse(self.export())
        receipt = cr.verify_groups(self.root)['nasa-eonet']
        self.assertIsNone(receipt['records'])
        self.assertIsNone(receipt['raw'])
        self.assertEqual(receipt['status'],'primary_failed')
        self.assertEqual(receipt['earthquake_only']['records'],0)
        next((self.root/'gods-eye/usgs-fallback').glob('*-raw.json')).write_text('{}')
        self.assertEqual(cr.verify_groups(self.root)['nasa-eonet']['status'],'missing_or_invalid')

    def test_all_unavailable_have_no_zero_counts(self):
        self.collect([OSError(),OSError()])
        item = cr.verify_groups(self.root)['nasa-eonet']
        self.assertEqual(item['earthquake_only'], {'status':'fallback_failed','records':None})
        self.assertIsNone(item['records'])

    def test_limited_social_backup_preserves_denial_and_privacy(self):
        def get(url):
            if url not in tw.PUBLIC_TAGS:
                raise OSError()
            item = {'uri':'https://mastodon.social/users/private/statuses/123','account':{'url':'https://mastodon.social/@private'},
                    'sensitive':False,'reblog':None,'visibility':'public','created_at':NOW.isoformat(),
                    'content':'<p>Missouri power outage PrivateInfo</p>'}
            return [item,dict(item,visibility='direct',uri=item['uri']+'2'),
                    dict(item,sensitive=True,uri=item['uri']+'3')], 'c'*64
        result = tw.collect_social(NOW,get)
        self.assertEqual(result['status'],'unavailable_or_incomplete')
        self.assertEqual(result['unique_candidates'],1)
        self.assertEqual(result['verified_claims'],0)
        self.assertNotIn('PrivateInfo',json.dumps(result))
        self.assertNotIn('@private',json.dumps(result))
        self.assertEqual(sum(r['status']=='unavailable' for r in result['query_receipts']),4)

    def test_extended_utility_origins_and_validation(self):
        summary = 'Customers Served: 45,010\nCustomers Out: 7\nLast Updated: 12/17/2026 1:55:00 AM CST\n'
        for key in ('new_mac','webster_electric'):
            value = utility._visible_summary(summary,NOW,provider=key)
            self.assertTrue(utility.public_view(value['url'],key))
            self.assertFalse(utility.public_view(value['url'],'white_river'))
            doc = {'schema':'watch-dawg-utility-aggregate/v1','observed_at_utc':NOW.isoformat(),'sources':{},
                   'direct_utility_coverage':{'status':'public_summary_observed','provider_summaries':{key:value}}}
            result = tw.review_utility(doc,NOW)[-1]
            self.assertIn(key,result['summary']['verified_providers'])
            self.assertEqual(result['coverage_status'],'unavailable_or_incomplete')
            value['customers_out'] = 0
            self.assertFalse(tw.review_utility(doc,NOW)[-1]['summary']['verified_providers'])
