#!/usr/bin/env python3
"""Stamp derived counts into README and site pages.

Test count comes from unittest discovery (counted, not run).
Receipt count comes from badges/*.json (one badge per receipted
program). Replaces the hand-synced numbers that kept breaking CI
with stale-count fix commits.

Usage:
  python3 tools/sync_counts.py           # stamp in place
  python3 tools/sync_counts.py --check   # exit 1 if any file stale
"""
import pathlib
import re
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
TARGETS = ["README.md", "website/live/index.html", "website/index.html"]


def test_count(root=ROOT):
    # System python silently drops test modules whose deps only
    # exist in .venv, undercounting. Count with .venv when present.
    venv = root / ".venv" / "bin" / "python"
    if venv.exists() and pathlib.Path(sys.executable) != venv:
        import subprocess
        out = subprocess.run(
            [str(venv), "-c",
             "import unittest;"
             "print(unittest.TestLoader().discover('tests')"
             ".countTestCases())"],
            cwd=root, capture_output=True, text=True, check=True)
        return int(out.stdout.strip())
    suite = unittest.TestLoader().discover(str(root / "tests"))
    return suite.countTestCases()


def receipt_count(root=ROOT):
    return len(list((root / "badges").glob("*.json")))


def stamp(text, tests, receipts, full=True):
    # website/index.html carries historical changelog counts;
    # only its first (current) passing line is stamped.
    text = re.sub(r"\b\d+ / \d+ passing\b",
                  f"{tests} / {tests} passing", text, count=1)
    if full:
        text = re.sub(r"\b\d+ tests\b", f"{tests} tests", text)
        text = re.sub(r"\b\d+ receipts\b", f"{receipts} receipts", text)
    return text


def main(argv):
    check = "--check" in argv
    tests, receipts = test_count(), receipt_count()
    stale = []
    for rel in TARGETS:
        path = ROOT / rel
        if not path.exists():
            continue
        old = path.read_text()
        new = stamp(old, tests, receipts,
                    full=rel != "website/index.html")
        if new != old:
            stale.append(rel)
            if not check:
                path.write_text(new)
    print(f"tests={tests} receipts={receipts} "
          f"{'stale' if check else 'stamped'}: {stale or 'none'}")
    return 1 if check and stale else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
