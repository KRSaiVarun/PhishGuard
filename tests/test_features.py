import unittest
from phishguard.features import normalize_url,extract_features
class FeatureTests(unittest.TestCase):
    def test_scheme_added(self): self.assertTrue(normalize_url("example.com").startswith("http://"))
    def test_ip_detected(self): self.assertEqual(extract_features("http://192.0.2.1/login")["ip_host"],1)
    def test_https(self): self.assertEqual(extract_features("https://example.com")["https"],1)
if __name__=="__main__": unittest.main()
