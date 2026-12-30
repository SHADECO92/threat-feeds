import json
import tempfile
import unittest
from pathlib import Path
from scripts import merge_feeds, feed_manifest

class FeedTests(unittest.TestCase):
    def test_hosts(self):
        self.assertEqual(merge_feeds.clean_domains("127.0.0.1\texample.com\n# comment\n/"), {"example.com"})
    def test_ips(self):
        self.assertEqual(merge_feeds.clean_ips("8.8.8.8\n1.2.3.0/24\n999.1.1.1"), {"8.8.8.8"})
    def test_whitelist(self):
        self.assertTrue(merge_feeds.suffix_match("a.example.com", {"example.com"}))
        self.assertFalse(merge_feeds.suffix_match("badexample.com", {"example.com"}))
    def test_missing_whitelist(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(RuntimeError):
                merge_feeds.load_whitelist(str(Path(d) / "missing"))
    def test_manifest(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            for name, count in (("ips.txt", 1000), ("domains.txt", 5000), ("urls.txt", 5000)):
                (root / name).write_text("".join(f"entry{i}\n" for i in range(count)))
            feed_manifest.main(d)
            self.assertEqual(json.loads((root / "manifest.json").read_text())["feeds"]["ips.txt"]["count"], 1000)
            (root / "ips.txt").write_text("")
            with self.assertRaises(ValueError):
                feed_manifest.main(d)

    def test_urlhaus(self):
        source = "https://urlhaus-api.abuse.ch/recent.csv"
        rows = '# header\n"1","date","https://sample.invalid/a,b","online"\n2,date,http://old.invalid/,offline'
        self.assertEqual(merge_feeds.clean_urls(rows, source), {"https://sample.invalid/a,b"})

    def test_no_secret_in_diagnostics(self):
        from unittest.mock import patch
        with patch.dict(merge_feeds.os.environ, {"URLHAUS_AUTH_KEY": "fake-secret"}):
            with patch.object(merge_feeds.requests, "get", side_effect=Exception("fake-secret")):
                with self.assertRaises(RuntimeError) as error:
                    merge_feeds.urlhaus_export("hostfile.txt")
                self.assertNotIn("fake-secret", str(error.exception))
