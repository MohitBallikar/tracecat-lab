import base64
import hashlib
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / "scripts"))
from intake import MAX_BYTES, main  # noqa: E402

EML = b"From: a@example.com\r\nTo: b@example.com\r\nSubject: Hi\r\n\r\nHello\r\n"


def run(data, name="a.txt"):
    return main(name, base64.b64encode(data).decode())


class IntakeTests(unittest.TestCase):
    def test_types_come_from_content(self):
        for data, kind in ((b"hello\n", "txt"), (EML, "eml"), (b"%PDF-1.4\n", "pdf")):
            got = run(data, "wrong.exe")
            self.assertTrue(got["accepted"], got)
            self.assertEqual((got["file_type"], got["file_name"]), (kind, f"wrong.{kind}"))
            self.assertEqual(got["sha256"], hashlib.sha256(data).hexdigest())

    def test_rejected_content(self):
        for data in (b"MZ\x90\x00", b"\x7fELF\x01", b"PK\x03\x04", b"<html></html>",
                     b"#!/bin/sh\n", b"\xff\xfe\x00"):
            got = run(data, "invoice.pdf")
            self.assertFalse(got["accepted"], data)
            self.assertIsNotNone(got["sha256"])

    def test_size_boundary(self):
        self.assertTrue(run(b"a" * MAX_BYTES)["accepted"])
        self.assertFalse(run(b"a" * (MAX_BYTES + 1))["accepted"])

    def test_bad_input(self):
        for content in (None, "", "not base64!", 7):
            self.assertFalse(main("a.txt", content)["accepted"])

    def test_name_is_neutralised(self):
        got = run(b"x", "../../[click](http://example.com)\n# hi.txt")
        self.assertRegex(got["file_name"], r"^[A-Za-z0-9_-]+\.txt$")

    def test_prose_with_from_is_not_email(self):
        self.assertEqual(run(b"Notes\nFrom: me\nTo: you\n")["file_type"], "txt")


if __name__ == "__main__":
    unittest.main()
