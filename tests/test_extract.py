import base64
import hashlib
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from extract import MAX_INDICATORS, MAX_TEXT, main  # noqa: E402


def run(data, kind="txt"):
    return main(base64.b64encode(data).decode(), kind, hashlib.sha256(data).hexdigest())


def fixture(name):
    return run((ROOT / "fixtures" / name).read_bytes(), name.rsplit(".", 1)[1])


def values(result, kind):
    return [i["value"] for i in result["indicators"] if i["type"] == kind]


class ExtractTests(unittest.TestCase):
    def test_file_hash_is_always_first(self):
        got = run(b"nothing here")
        self.assertEqual(got["indicators"][0]["source"], "file")
        self.assertEqual(len(got["indicators"]), 1)

    def test_pdf_text_and_hidden_link(self):
        got = fixture("linked.pdf")
        self.assertEqual(got["status"], "ok", got["notes"])
        self.assertEqual(values(got, "url"), ["http://hidden-link.example.net/open"])
        self.assertEqual(values(got, "ip"), ["203.0.113.99"])

    def test_malformed_pdf_needs_review(self):
        got = fixture("malformed.pdf")
        self.assertEqual((got["status"], got["needs_review"], got["complete"]),
                         ("failed", True, False))

    def test_email_html_links_and_defanged_text(self):
        got = fixture("low_trust_sites.eml")
        self.assertEqual(got["status"], "ok", got["notes"])
        self.assertIn("http://testsafebrowsing.appspot.com/s/phishing.html", values(got, "url"))
        self.assertIn("http://malware.wicar.org/data/eicar.com", values(got, "url"))
        self.assertIn("malware.wicar.org", values(got, "domain"))
        self.assertEqual(len(values(got, "hash")), 2)

    def test_cap_dedupe_and_internal(self):
        got = fixture("many_indicators.txt")
        self.assertEqual(len(got["indicators"]), MAX_INDICATORS)
        self.assertEqual(got["dropped"]["over_cap"], 9)
        self.assertEqual(got["dropped"]["internal"], 3)
        self.assertFalse(got["complete"])
        for kind in ("url", "domain", "ip"):
            self.assertEqual(len(values(got, kind)), 3)

    def test_disguised_internal_addresses(self):
        got = run(b"http://2130706433/ http://0x7f.1/ http://[::ffff:10.0.0.1]/ "
                  b"http://[::1]/ http://user@169.254.169.254/latest fd00::1")
        self.assertEqual(len(got["indicators"]), 1, got["indicators"])

    def test_public_ipv6_and_credentials_removed(self):
        got = run(b"2606:4700::1111 http://user:pw@Example.COM:8080/a#frag 10:20:30")
        self.assertEqual(values(got, "ip"), ["2606:4700::1111"])
        self.assertEqual(values(got, "url"), ["http://example.com:8080/a"])

    def test_file_names_are_not_domains(self):
        got = run(b"see notes.txt setup.exe run.sh version 1.2 e.g. this")
        self.assertEqual(values(got, "domain"), [])
        self.assertEqual(got["dropped"]["ambiguous"], 1)

    def test_comment_cannot_be_broken_out_of(self):
        got = run(b"http://example.com/`**x**[a](b)\n")
        for item in got["comment"].split("shown defanged):")[1].strip().splitlines():
            self.assertEqual(item.count("`"), 2)

    def test_embedded_file_is_hashed_and_flagged(self):
        body = base64.b64encode(b"inner")
        got = run(b"From: a@example.com\nTo: b@example.com\nMIME-Version: 1.0\n"
                  b"Content-Type: multipart/mixed; boundary=B\n\n--B\nContent-Type: text/plain\n\nhi\n"
                  b"--B\nContent-Type: application/octet-stream\nContent-Transfer-Encoding: base64\n\n"
                  + body + b"\n--B--\n", "eml")
        self.assertEqual(got["status"], "partial")
        self.assertIn(hashlib.sha256(b"inner").hexdigest(), values(got, "hash"))

    def test_large_input_and_text_cut(self):
        got = run(b"a." * (2 * 1024 * 1024) + b" http://example.com/end")
        self.assertEqual(len(got["text"]), MAX_TEXT)
        self.assertFalse(got["complete"])
        self.assertIn("http://example.com/end", values(got, "url"))

    def test_hash_mismatch_is_an_error(self):
        with self.assertRaises(ValueError):
            main(base64.b64encode(b"x").decode(), "txt", "0" * 64)


if __name__ == "__main__":
    unittest.main()
