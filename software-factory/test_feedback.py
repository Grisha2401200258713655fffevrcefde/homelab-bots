import unittest
from unittest.mock import patch
import doctor
import reporter

class FeedbackTests(unittest.TestCase):
    def test_sanitized(self):
        item=doctor.clean_event({"kind":"worker","repo":"valid/project","sha":"a"*40,
            "state":"passed","accepted":True,"token":"SECRET","log":"private"})
        self.assertEqual(item,{"kind":"worker","public_repo":"valid/project","sha":"a"*40,
            "state":"passed","accepted":True})

    def test_invalid_repo_dropped(self):
        item=doctor.clean_event({"kind":"worker","repo":"https://token@private","state":"passed"})
        self.assertNotIn("public_repo",item)

    def test_untrusted_error(self):
        self.assertEqual(doctor.clean_event({"kind":"error","error_type":"password=123"})["error_type"],"Other")

    @patch("reporter.request",return_value={"private":False,"visibility":"public"})
    def test_public_rejected(self,req):
        with self.assertRaises(RuntimeError):
            reporter.private_repo("owner/homelab-telemetry","test")

    @patch("reporter.request",return_value={"private":True,"visibility":"private"})
    def test_private_accepted(self,req):
        self.assertTrue(reporter.private_repo("owner/homelab-telemetry","test")["private"])

if __name__=="__main__":
    unittest.main()
