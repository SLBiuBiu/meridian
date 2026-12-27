"""tools/deploy_site.py + tools/outreach_check.py, offline.

Live behavior is exercised by hand (--verify-only /
outreach sweep); these tests pin the payload shape, the
alias-verification logic, and the GitHub summary parsing
without network or a deployment.
"""
import base64
import importlib.util
import io
import json
import pathlib
import tempfile
import unittest
import urllib.error

ROOT = pathlib.Path(__file__).resolve().parent.parent


def load(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "tools" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


deploy_site = load("deploy_site")
outreach = load("outreach_check")


class DeployPayloadTests(unittest.TestCase):
    def _live_dir(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        live = pathlib.Path(tmp.name)
        (live / "index.html").write_text(
            "<p>641 tests. Iteration 24: x</p>")
        (live / "vercel.json").write_text("{}")
        (live / "assets").mkdir()
        (live / "assets" / "a.js").write_text("1")
        return live

    def test_files_go_under_src_with_output_directory(self):
        payload = deploy_site.build_payload(
            "meridian", self._live_dir())
        body = payload["requestBody"]
        self.assertEqual(body["target"], "production")
        self.assertEqual(
            body["projectSettings"]["outputDirectory"], "src")
        files = {f["file"]: f for f in body["files"]}
        self.assertEqual(
            sorted(files),
            ["src/assets/a.js", "src/index.html",
             "src/vercel.json"])
        # Text files ride as plain UTF-8 (base64 would push the
        # connector CLI argv payload past the exec limit).
        self.assertEqual(files["src/assets/a.js"]["data"], "1")
        self.assertNotIn("encoding", files["src/index.html"])

    def test_expected_strings_from_stamp(self):
        self.assertEqual(
            deploy_site.expected_strings(self._live_dir()),
            ["641 tests", "Iteration 24"])

    def test_missing_stamp_fails(self):
        live = self._live_dir()
        (live / "index.html").write_text("<p>no stamp</p>")
        with self.assertRaises(RuntimeError):
            deploy_site.expected_strings(live)

    def test_verify_aliases_requires_strings_not_just_200(self):
        pages = {
            deploy_site.ALIASES[0]: (200, "641 tests Iteration 24"),
            deploy_site.ALIASES[1]: (200, "stale page"),
        }
        failures = deploy_site.verify_aliases(
            expected=["641 tests", "Iteration 24"],
            fetch=lambda url: pages[url])
        self.assertEqual(failures, [deploy_site.ALIASES[1]])

    def test_parse_tool_result_unwraps_mcp_content(self):
        stdout = json.dumps({"content": [{"text": json.dumps(
            {"result": {"teams": [{"id": "team_x"}]}})}]})
        self.assertEqual(
            deploy_site.parse_tool_result(stdout),
            {"teams": [{"id": "team_x"}]})


def fake_github(path):
    if path == f"/repos/{outreach.REPO}":
        return {"stargazers_count": 3, "forks_count": 1,
                "open_issues_count": 9}
    if "/pulls/" in path:
        return {"state": "open", "merged_at": None,
                "title": "Add Meridian", "comments": 1,
                "review_comments": 2,
                "updated_at": "2026-12-27T00:00:00Z",
                "html_url": "https://example.invalid/pr"}
    if path.endswith("/comments?per_page=100"):
        return [{"user": {"login": "someone"},
                 "created_at": "2026-12-27T01:00:00Z"}]
    return {"state": "open", "title": "Starter", "comments": 1,
            "assignees": [{"login": "claimer"}],
            "updated_at": "2026-12-27T00:00:00Z",
            "html_url": "https://example.invalid/issue"}


class OutreachTests(unittest.TestCase):
    def test_collect_summarizes_everything(self):
        report = outreach.collect(fetch_fn=fake_github)
        self.assertEqual(report["errors"], {})
        self.assertEqual(report["repo"]["stars"], 3)
        self.assertEqual(len(report["starter_issues"]),
                         len(outreach.STARTER_ISSUES))
        self.assertEqual(len(report["pull_requests"]),
                         len(outreach.PULL_REQUESTS))
        self.assertEqual(len(report["trial_issues"]), 1)
        issue = report["starter_issues"][0]
        self.assertEqual(issue["assignees"], ["claimer"])
        self.assertEqual(issue["last_commenter"], "someone")
        text = outreach.format_summary(report)
        self.assertIn("claimed by claimer", text)
        self.assertIn("quantum-escrow#1", text)

    def test_rate_limit_keeps_partial_results(self):
        def limited(path):
            if "/pulls/" in path:
                raise outreach.RateLimited(1893456000)
            return fake_github(path)
        report = outreach.collect(fetch_fn=limited)
        self.assertEqual(report["pull_requests"], [])
        self.assertTrue(report["starter_issues"])
        self.assertTrue(all(
            "rate limit" in e for e in report["errors"].values()))

    def test_fetch_raises_rate_limited_on_exhausted_quota(self):
        def opener(request, timeout=None):
            raise urllib.error.HTTPError(
                request.full_url, 403, "rate limited",
                {"X-RateLimit-Remaining": "0",
                 "X-RateLimit-Reset": "1893456000"},
                io.BytesIO(b"{}"))
        with self.assertRaises(outreach.RateLimited):
            outreach.fetch("/repos/x/y", opener=opener)


if __name__ == "__main__":
    unittest.main()
