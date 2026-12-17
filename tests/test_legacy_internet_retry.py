import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

spec = importlib.util.spec_from_file_location("legacy", Path(__file__).parents[1] / "scripts/sentinel_live_evidence_diagnostic.py")
legacy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(legacy)


class NationalSampleRetryTests(unittest.TestCase):
    def test_timeout_can_recover_with_receipt(self):
        attempts = []
        with patch.object(legacy, "read", side_effect=[TimeoutError("timed out"), b'{"count":12}']) as fetch, patch.object(legacy.time, "sleep") as sleep:
            self.assertEqual(legacy.read_internet_with_retry("https://atlas.ripe.net/api/v2/probes/", attempts), b'{"count":12}')
        self.assertEqual(fetch.call_count, 2)
        sleep.assert_called_once_with(1)
        self.assertEqual([x["status"] for x in attempts], ["failed", "retrieved"])

    def test_exhausted_timeout_stays_failure_and_denial_is_not_retried(self):
        for error, count in ((TimeoutError("timed out"), 3), (HTTPError("https://atlas.ripe.net/", 403, "Forbidden", {}, None), 1)):
            attempts = []
            with patch.object(legacy, "read", side_effect=error) as fetch, patch.object(legacy.time, "sleep"):
                with self.assertRaises(type(error)):
                    legacy.read_internet_with_retry("https://atlas.ripe.net/api/v2/probes/", attempts)
            self.assertEqual(fetch.call_count, count)
            self.assertEqual(len(attempts), count)
            self.assertFalse(attempts[-1]["retried"])
