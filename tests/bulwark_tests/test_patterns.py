import unittest

from bulwark.patterns import mask, scan_text


class TestMask(unittest.TestCase):
    def test_long_value_masked(self):
        out = mask("AKIAFAKE000000000001")
        self.assertTrue(out.startswith("AKI"))
        self.assertTrue(out.endswith("(length 20)"))
        self.assertNotIn("FAKE0000", out)

    def test_short_value_fully_masked(self):
        self.assertNotIn("abc", mask("abc123"))


class TestScanText(unittest.TestCase):
    def test_aws_key_found(self):
        hits = scan_text('const k = "AKIAFAKE000000000001";')
        names = [h["pattern"] for h in hits]
        self.assertIn("aws_access_key_id", names)

    def test_assignment_found_and_masked(self):
        hits = scan_text('var password = "hunter2-not-real";')
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["pattern"], "secret_assignment")
        self.assertNotIn("hunter2-not-real", hits[0]["masked"])

    def test_private_key_found_critical(self):
        hits = scan_text("-----BEGIN PRIVATE KEY-----")
        self.assertEqual(hits[0]["severity"], "critical")

    def test_no_double_report_for_key_in_assignment(self):
        hits = scan_text('api_key = "AKIAFAKE000000000001"')
        patterns = [h["pattern"] for h in hits]
        self.assertEqual(patterns.count("aws_access_key_id"), 1)
        self.assertNotIn("secret_assignment", patterns)

    def test_clean_code_no_hits(self):
        self.assertEqual(scan_text("const x = 1 + 2;"), [])

    def test_line_numbers(self):
        text = "line one\nline two\nvar password = \"hunter2-not-real\";"
        hits = scan_text(text)
        self.assertEqual(hits[0]["line"], 3)


if __name__ == "__main__":
    unittest.main()
