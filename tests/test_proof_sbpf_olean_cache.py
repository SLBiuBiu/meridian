"""Olean cache + bounded kernel pool
(proof/sbpf_signed.py ensure_sbpf_olean /
run_kernel_pool).

No Lean toolchain needed: the olean build is injected
as a fake that writes a marker olean, so these tests
pin the cache key/invalidation logic itself -- a
changed Sbpf.lean hash (or Lean version) is never
reused, a partial/foreign entry is rebuilt, an
unwritable cache falls back to the caller's temp dir,
and the pool preserves job order at two workers.
"""
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "proof"))

import sbpf_signed as ss  # noqa: E402


def fake_build(calls, fail=False):
    def build(lean, source_bytes, dest):
        calls.append((lean, source_bytes, Path(dest)))
        if fail:
            return SimpleNamespace(
                returncode=1, stdout="",
                stderr="fake build error")
        Path(dest, "Sbpf.lean").write_bytes(source_bytes)
        Path(dest, "Sbpf.olean").write_bytes(
            b"olean:" + source_bytes)
        return SimpleNamespace(
            returncode=0, stdout="", stderr="")
    return build


class OleanCacheKey(unittest.TestCase):
    def test_key_depends_on_source_and_version(self):
        base = ss.olean_cache_key(b"theorem a", "lean 1")
        self.assertEqual(
            base, ss.olean_cache_key(b"theorem a",
                                      "lean 1"))
        # Any source change is a different entry: a
        # stale olean can never be reused across a
        # changed hash.
        self.assertNotEqual(
            base, ss.olean_cache_key(b"theorem b",
                                     "lean 1"))
        self.assertNotEqual(
            base, ss.olean_cache_key(b"theorem a ",
                                     "lean 1"))
        # Toolchain change also invalidates.
        self.assertNotEqual(
            base, ss.olean_cache_key(b"theorem a",
                                     "lean 2"))

    def test_cache_root_env_override(self):
        with mock.patch.dict(
                os.environ,
                {ss.OLEAN_CACHE_ENV: "/tmp/somewhere"}):
            self.assertEqual(ss.olean_cache_root(),
                             Path("/tmp/somewhere"))
        with mock.patch.dict(os.environ, {}, clear=True):
            root = ss.olean_cache_root()
            self.assertEqual(root.name, "meridian-lean")
            self.assertEqual(root.parent.name, ".cache")


class EnsureSbpfOlean(unittest.TestCase):
    def ensure(self, tmp, calls, source=b"theorem a",
               version="lean 1", fail=False):
        return ss.ensure_sbpf_olean(
            "lean", Path(tmp) / "fallback",
            source_bytes=source,
            cache_root=Path(tmp) / "cache",
            lean_version=version,
            build=fake_build(calls, fail=fail))

    def test_miss_builds_then_hit_reuses(self):
        with tempfile.TemporaryDirectory() as tmp:
            calls = []
            entry, info = self.ensure(tmp, calls)
            self.assertEqual(len(calls), 1)
            self.assertFalse(info["hit"])
            self.assertTrue(info["cached"])
            self.assertEqual(entry.name, info["key"])
            self.assertEqual(
                (entry / "Sbpf.olean").read_bytes(),
                b"olean:theorem a")
            entry2, info2 = self.ensure(tmp, calls)
            self.assertEqual(len(calls), 1)
            self.assertTrue(info2["hit"])
            self.assertEqual(entry2, entry)

    def test_changed_source_never_reuses(self):
        with tempfile.TemporaryDirectory() as tmp:
            calls = []
            entry_a, _ = self.ensure(tmp, calls)
            entry_b, info_b = self.ensure(
                tmp, calls, source=b"theorem b")
            self.assertEqual(len(calls), 2)
            self.assertFalse(info_b["hit"])
            self.assertNotEqual(entry_a, entry_b)
            self.assertEqual(
                (entry_b / "Sbpf.olean").read_bytes(),
                b"olean:theorem b")
            # The old entry is untouched and still
            # hits for its own hash.
            _, info_a2 = self.ensure(tmp, calls)
            self.assertTrue(info_a2["hit"])
            self.assertEqual(len(calls), 2)

    def test_changed_version_never_reuses(self):
        with tempfile.TemporaryDirectory() as tmp:
            calls = []
            self.ensure(tmp, calls)
            _, info = self.ensure(tmp, calls,
                                  version="lean 2")
            self.assertEqual(len(calls), 2)
            self.assertFalse(info["hit"])

    def test_partial_or_foreign_entry_rebuilt(self):
        with tempfile.TemporaryDirectory() as tmp:
            calls = []
            entry, info = self.ensure(tmp, calls)
            # Foreign marker: not this key's build.
            (entry / "key.txt").write_text("0" * 64)
            entry2, info2 = self.ensure(tmp, calls)
            self.assertEqual(len(calls), 2)
            self.assertFalse(info2["hit"])
            self.assertEqual(
                (entry2 / "key.txt").read_text().strip(),
                info["key"])
            # Empty olean: partial write, rebuilt.
            (entry2 / "Sbpf.olean").write_bytes(b"")
            _, info3 = self.ensure(tmp, calls)
            self.assertEqual(len(calls), 3)
            self.assertFalse(info3["hit"])

    def test_unwritable_cache_falls_back(self):
        with tempfile.TemporaryDirectory() as tmp:
            fallback = Path(tmp) / "fallback"
            fallback.mkdir()
            blocker = Path(tmp) / "blocker"
            blocker.write_text("not a directory")
            calls = []
            entry, info = ss.ensure_sbpf_olean(
                "lean", fallback,
                source_bytes=b"theorem a",
                cache_root=blocker / "cache",
                lean_version="lean 1",
                build=fake_build(calls))
            self.assertEqual(entry, fallback)
            self.assertFalse(info["hit"])
            self.assertFalse(info["cached"])
            self.assertTrue(
                (fallback / "Sbpf.olean").is_file())

    def test_build_failure_reported_not_cached(self):
        with tempfile.TemporaryDirectory() as tmp:
            calls = []
            entry, info = self.ensure(tmp, calls,
                                      fail=True)
            self.assertIsNone(entry)
            self.assertIn("fake build error",
                          info["stderr_tail"])
            # Nothing published under the key, so the
            # next call retries the build.
            cache = Path(tmp) / "cache"
            self.assertFalse((cache / info["key"]).exists())
            entry2, info2 = self.ensure(tmp, calls)
            self.assertIsNotNone(entry2)
            self.assertFalse(info2["hit"])


class KernelPool(unittest.TestCase):
    def test_pool_preserves_order_at_two_workers(self):
        self.assertEqual(ss.KERNEL_WORKERS, 2)
        lock = threading.Lock()
        state = {"active": 0, "peak": 0}

        def job(i):
            def run():
                with lock:
                    state["active"] += 1
                    state["peak"] = max(
                        state["peak"], state["active"])
                time.sleep(0.05)
                with lock:
                    state["active"] -= 1
                return i
            return run

        results = ss.run_kernel_pool(
            [job(i) for i in range(6)])
        self.assertEqual(results, list(range(6)))
        self.assertEqual(state["peak"], 2)

    def test_pool_rescues_silently_killed_job(self):
        calls = {"killed": 0, "genuine": 0}

        def killed_job():
            calls["killed"] += 1
            if calls["killed"] == 1:
                # Silent nonzero exit: OOM kill, not a
                # verdict.
                return {"ok": False, "attempts": 3,
                        "output_tail": ""}
            return {"ok": True, "attempts": 1,
                    "output_tail": ""}

        def genuine_job():
            calls["genuine"] += 1
            # Printed kernel error: a real rejection,
            # never rescued.
            return {"ok": False, "attempts": 1,
                    "output_tail": "kernel error"}

        results = ss.run_kernel_pool(
            [killed_job, genuine_job,
             lambda: {"ok": True, "attempts": 1,
                      "output_tail": ""}])
        self.assertTrue(results[0]["ok"])
        # Attempts summed across pool + rescue.
        self.assertEqual(results[0]["attempts"], 4)
        self.assertFalse(results[1]["ok"])
        self.assertEqual(calls, {"killed": 2,
                                 "genuine": 1})

    def test_pool_single_job(self):
        self.assertEqual(ss.run_kernel_pool([lambda: 7]),
                         [7])
        self.assertEqual(ss.run_kernel_pool([]), [])


if __name__ == "__main__":
    unittest.main()
