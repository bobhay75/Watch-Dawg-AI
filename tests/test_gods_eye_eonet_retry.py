import errno
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError, URLError

from scripts import gods_eye_nasa_eonet as eonet


def http_error(code, headers=None):
    return HTTPError(eonet.BASE,code,"test response",headers,None)


class EonetRetryTests(unittest.TestCase):
    def setUp(self):
        self.doc={"events":[]}
        self.raw=b'{"events":[]}'

    def test_whitelist_retried(self):
        errors=[URLError(OSError(n,"test")) for n in (errno.ENETUNREACH,errno.ETIMEDOUT,errno.ECONNRESET,errno.EHOSTUNREACH)]
        errors += [TimeoutError(),URLError(TimeoutError())]+[http_error(n) for n in (429,502,503,504)]
        for error in errors:
            with self.subTest(error=error),patch.object(eonet,"read_feed",side_effect=[error,(self.doc,self.raw)]) as read,patch.object(eonet.time,"sleep") as sleep:
                attempts=[]
                self.assertEqual(eonet.read_with_retry(None,eonet.BASE,attempts),(self.doc,self.raw))
                self.assertEqual(read.call_count,2)
                sleep.assert_called_once_with(10.0)
                self.assertEqual([a["status"] for a in attempts],["failed","retrieved"])
                self.assertTrue(attempts[0]["retry_performed"])

    def test_nontransient_and_parse_errors_not_retried(self):
        errors=[http_error(403),http_error(401),http_error(404),http_error(500),URLError(OSError(errno.EACCES,"denied")),URLError("unknown"),ValueError("malformed JSON")]
        for error in errors:
            with self.subTest(error=error),patch.object(eonet,"read_feed",side_effect=error) as read,patch.object(eonet.time,"sleep") as sleep:
                attempts=[]
                with self.assertRaises(type(error)):
                    eonet.read_with_retry(None,eonet.BASE,attempts)
                read.assert_called_once()
                sleep.assert_not_called()
                self.assertFalse(attempts[0]["retryable"])

    def test_bounded_exhaustion(self):
        error=URLError(OSError(errno.ENETUNREACH,"unreachable"))
        with patch.object(eonet,"read_feed",side_effect=error) as read,patch.object(eonet.time,"sleep") as sleep:
            attempts=[]
            with self.assertRaises(URLError):
                eonet.read_with_retry(None,eonet.BASE,attempts)
            self.assertEqual(read.call_count,4)
            self.assertEqual([c.args for c in sleep.call_args_list],[(10.0,),(25.0,),(45.0,)])
            self.assertEqual([a["errno"] for a in attempts],[errno.ENETUNREACH]*4)
            self.assertFalse(attempts[-1]["retry_performed"])

    def test_retry_after_short_honored_long_deferred(self):
        with patch.object(eonet,"read_feed",side_effect=[http_error(429,{"Retry-After":"40"}),(self.doc,self.raw)]),patch.object(eonet.time,"sleep") as sleep:
            eonet.read_with_retry(None,eonet.BASE,[])
            sleep.assert_called_once_with(40.0)
        with patch.object(eonet,"read_feed",side_effect=http_error(429,{"Retry-After":"120"})) as read,patch.object(eonet.time,"sleep") as sleep:
            with self.assertRaises(HTTPError):
                eonet.read_with_retry(None,eonet.BASE,[])
            read.assert_called_once()
            sleep.assert_not_called()

    def test_recovery_after_observed_three_transport_failures(self):
        failures=[URLError(OSError(errno.ENETUNREACH,"unreachable")),
                  URLError(TimeoutError()), TimeoutError()]
        with tempfile.TemporaryDirectory() as work, \
             patch.object(eonet,"read_feed",side_effect=failures+[(self.doc,self.raw)]) as read, \
             patch.object(eonet.time,"sleep") as sleep:
            transport={}
            result=eonet.collect(work,transport=transport)
            self.assertEqual(read.call_count,4)
            self.assertEqual([x.args for x in sleep.call_args_list],[(10.0,),(25.0,),(45.0,)])
            self.assertEqual([a["status"] for a in transport["attempts"]],["failed"]*3+["retrieved"])
            self.assertEqual(transport["exit_code"],0)
            self.assertEqual(result["collection_status"],"primary_collected_unverified")
            self.assertEqual(result["fallback"]["status"],"not_needed")
            self.assertFalse(result["public_release_approved"])

    def test_direct_network_oserror_retried_but_denial_is_not(self):
        self.assertTrue(eonet.retryable(OSError(errno.ENETUNREACH,"unreachable")))
        self.assertTrue(eonet.retryable(ConnectionResetError(errno.ECONNRESET,"reset")))
        self.assertFalse(eonet.retryable(PermissionError(errno.EACCES,"denied")))

    def test_fixture_does_not_retry(self):
        with patch.object(eonet,"read_feed",side_effect=TimeoutError) as read,patch.object(eonet.time,"sleep") as sleep:
            attempts=[]
            with self.assertRaises(TimeoutError):
                eonet.read_with_retry("fixture.json",eonet.BASE,attempts)
            read.assert_called_once()
            sleep.assert_not_called()
            self.assertFalse(attempts[0]["retryable"])

    def test_fixture_bytes_retained_and_no_network(self):
        with tempfile.TemporaryDirectory() as work:
            root=Path(work)
            fixture=root/"fixture.json"
            fixture.write_bytes(self.raw)
            out=root/"out"
            with patch("sys.argv",["eonet","--fixture",str(fixture),"--output-dir",str(out)]),patch.object(eonet.time,"sleep") as sleep:
                eonet.main()
            sleep.assert_not_called()
            receipt=json.loads(next(out.glob("*-nasa-transport-receipt.json")).read_text())
            self.assertEqual((receipt["mode"],receipt["status"],receipt["attempt_count"],receipt["exit_code"]),("fixture","successful",1,0))
            self.assertEqual(next(out.glob("*-raw.json")).read_bytes(),self.raw)
            self.assertTrue((out/"nasa-dashboard.html").is_file())

    def test_live_failure_retains_evidence_and_propagates(self):
        with tempfile.TemporaryDirectory() as work:
            out=Path(work)
            with patch("sys.argv",["eonet","--output-dir",str(out)]),patch.object(eonet,"read_feed",side_effect=URLError(OSError(errno.ENETUNREACH,"unreachable"))),patch.object(eonet.time,"sleep"):
                with self.assertRaises(SystemExit) as failed:
                    eonet.main()
                self.assertEqual(failed.exception.code, 1)
            receipt=json.loads(next(out.glob("*-nasa-transport-receipt.json")).read_text())
            self.assertEqual((receipt["mode"],receipt["status"],receipt["attempt_count"],receipt["exit_code"]),("live","failed",4,1))
            self.assertEqual(receipt["fallback"]["status"],"fallback_failed")
            self.assertIsNone(receipt["event_count"])
            self.assertIsNone(json.loads(next(out.glob("*-observations.json")).read_text())["events"])
            self.assertIn("unavailable",(out/"nasa-dashboard.html").read_text())

    def test_invalid_schema_not_retried_and_failed_receipt(self):
        with tempfile.TemporaryDirectory() as work:
            out=Path(work)
            with patch("sys.argv",["eonet","--output-dir",str(out)]),patch.object(eonet,"read_feed",return_value=({},b'{}')) as read,patch.object(eonet.time,"sleep") as sleep:
                with self.assertRaises(SystemExit) as failed:
                    eonet.main()
            self.assertEqual(failed.exception.code, 1)
            self.assertEqual(read.call_count, 2)
            self.assertEqual(read.call_args_list[1].args[1],eonet.fallback.URL)
            sleep.assert_not_called()
            receipt=json.loads(next(out.glob("*-nasa-transport-receipt.json")).read_text())
            self.assertEqual((receipt["status"],receipt["exit_code"],receipt["attempt_count"]),("failed",1,1))
            self.assertEqual(receipt["attempts"][0]["status"],"retrieved")


if __name__=="__main__":
    unittest.main()
