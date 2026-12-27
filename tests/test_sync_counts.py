import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location(
    "sync_counts", ROOT / "tools" / "sync_counts.py")
sync_counts = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sync_counts)


class StampTests(unittest.TestCase):
    def test_stamps_all_patterns(self):
        text = "597 tests, 597 / 597 passing, 26 receipts"
        self.assertEqual(
            sync_counts.stamp(text, 610, 27),
            "610 tests, 610 / 610 passing, 27 receipts")

    def test_leaves_other_numbers(self):
        text = "7,024 instructions, 101/101 agree, 42.38%"
        self.assertEqual(sync_counts.stamp(text, 610, 27), text)

    def test_stamps_spelled_current_count(self):
        text = ("Five hundred ninety-seven tests. "
                "five hundred ninety-seven tests. "
                "One hundred fifty-eight tests at that point.")
        self.assertEqual(
            sync_counts.stamp(text, 628, 27, full=False),
            "Six hundred twenty-eight tests. "
            "six hundred twenty-eight tests. "
            "One hundred fifty-eight tests at that point.")

    def test_receipt_count_matches_badges(self):
        self.assertGreaterEqual(sync_counts.receipt_count(), 26)


if __name__ == "__main__":
    unittest.main()
