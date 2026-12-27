import importlib.util
import pathlib
import tempfile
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


class TestCountTests(unittest.TestCase):
    """Regression: counting in-process undercounted when the
    script ran as `.venv/bin/python tools/sync_counts.py`
    (tools/ on sys.path, repo root absent, test modules
    importing repo packages collapsing into FailedTests).
    The count now comes from a subprocess with the root on
    PYTHONPATH, whichever interpreter launched it."""

    def _fake_root(self, test_source):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = pathlib.Path(tmp.name)
        (root / "tests").mkdir()
        (root / "rootpkg.py").write_text("VALUE = 1\n")
        (root / "tests" / "test_fake.py").write_text(test_source)
        return root

    def test_counts_modules_importing_root_package(self):
        root = self._fake_root(
            "import unittest\n"
            "import rootpkg\n"
            "class T(unittest.TestCase):\n"
            "    def test_a(self): self.assertEqual(rootpkg.VALUE, 1)\n"
            "    def test_b(self): pass\n"
            "    def test_c(self): pass\n")
        self.assertEqual(sync_counts.test_count(root), 3)

    def test_discovery_error_is_not_a_smaller_count(self):
        root = self._fake_root(
            "import no_such_module_xyz\n"
            "import unittest\n"
            "class T(unittest.TestCase):\n"
            "    def test_a(self): pass\n")
        with self.assertRaises(RuntimeError) as ctx:
            sync_counts.test_count(root)
        self.assertIn("partial suite", str(ctx.exception))

    def test_interpreter_prefers_venv(self):
        root = self._fake_root("")
        venv_python = root / ".venv" / "bin" / "python"
        venv_python.parent.mkdir(parents=True)
        venv_python.write_text("")
        self.assertEqual(sync_counts.count_interpreter(root),
                         str(venv_python))


if __name__ == "__main__":
    unittest.main()
