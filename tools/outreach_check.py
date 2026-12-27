#!/usr/bin/env python3
"""Read-only outreach/trial status sweep via the public GitHub API.

Checks, in parallel, everything outreach is waiting on:
  - starter issues #13-16 and #18-20 on this repo (state,
    assignees, comment count, latest commenter) -- a claim or
    a new comment is the signal to act on;
  - awesome-list / directory PRs (solana-oss#135,
    lean-programming#20, formal-verification#36,
    solana-security#38, Up For Grabs#6865);
  - the quantum-escrow receipt-trial issue;
  - stars/forks on this repo.

No auth and no personal account: unauthenticated
api.github.com reads only (60 requests/hour/IP; this sweep is
about a dozen). Rate limiting is reported, not retried into:
a 403/429 with X-RateLimit-Remaining: 0 stops the sweep and
says when the window resets, keeping whatever already landed.

Usage:
  python3 tools/outreach_check.py           # human summary
  python3 tools/outreach_check.py --json    # machine summary
"""
import argparse
import concurrent.futures
import json
import sys
import urllib.error
import urllib.request
from datetime import UTC, datetime

API = "https://api.github.com"
REPO = "meridian-network-33/meridian"
STARTER_ISSUES = (13, 14, 15, 16, 18, 19, 20)
PULL_REQUESTS = (
    ("StockpileLabs/awesome-solana-oss", 135),
    ("saviorand/awesome-lean-programming", 20),
    ("ElNiak/awesome-formal-verification", 36),
    ("0xMacro/awesome-solana-security", 38),
    ("up-for-grabs/up-for-grabs.net", 6865),
)
TRIAL_ISSUES = (
    ("ASCorreia/quantum-escrow", 1),
)


class RateLimited(Exception):
    def __init__(self, reset_epoch):
        self.reset_epoch = reset_epoch
        when = ""
        if reset_epoch:
            when = " until " + datetime.fromtimestamp(
                reset_epoch, UTC).strftime(
                    "%Y-%m-%d %H:%M UTC")
        super().__init__(f"GitHub API rate limit{when}")


def fetch(path, opener=None):
    """GET one API path; returns parsed JSON.

    Raises RateLimited on an exhausted unauthenticated quota,
    RuntimeError on other HTTP failures."""
    request = urllib.request.Request(
        API + path,
        headers={"Accept": "application/vnd.github+json",
                 "User-Agent": "meridian-outreach-check"})
    open_fn = opener or urllib.request.urlopen
    try:
        with open_fn(request, timeout=30) as resp:
            return json.loads(resp.read().decode())
    except urllib.error.HTTPError as exc:
        remaining = exc.headers.get("X-RateLimit-Remaining")
        if exc.code in (403, 429) and remaining == "0":
            reset = exc.headers.get("X-RateLimit-Reset")
            raise RateLimited(
                int(reset) if reset and reset.isdigit()
                else None) from exc
        raise RuntimeError(
            f"GET {path} -> HTTP {exc.code}") from exc


def _issue_summary(repo, number, fetch_fn):
    issue = fetch_fn(f"/repos/{repo}/issues/{number}")
    summary = {
        "repo": repo,
        "number": number,
        "state": issue["state"],
        "title": issue["title"],
        "comments": issue["comments"],
        "assignees": [a["login"]
                      for a in issue.get("assignees", [])],
        "updated_at": issue["updated_at"],
        "url": issue["html_url"],
    }
    if issue["comments"]:
        comments = fetch_fn(
            f"/repos/{repo}/issues/{number}/comments"
            "?per_page=100")
        if comments:
            last = comments[-1]
            summary["last_commenter"] = last["user"]["login"]
            summary["last_comment_at"] = last["created_at"]
    return summary


def _pr_summary(repo, number, fetch_fn):
    pr = fetch_fn(f"/repos/{repo}/pulls/{number}")
    return {
        "repo": repo,
        "number": number,
        "state": ("merged" if pr.get("merged_at")
                  else pr["state"]),
        "title": pr["title"],
        "comments": pr["comments"] + pr.get("review_comments", 0),
        "updated_at": pr["updated_at"],
        "url": pr["html_url"],
    }


def _repo_summary(fetch_fn):
    repo = fetch_fn(f"/repos/{REPO}")
    return {"repo": REPO, "stars": repo["stargazers_count"],
            "forks": repo["forks_count"],
            "open_issues": repo["open_issues_count"]}


def collect(fetch_fn=fetch, max_workers=8):
    """Run every check in parallel; partial results survive a
    rate limit (reported under 'rate_limited')."""
    jobs = {}
    jobs["repo"] = lambda: _repo_summary(fetch_fn)
    for number in STARTER_ISSUES:
        jobs[f"issue-{number}"] = (
            lambda n=number: _issue_summary(REPO, n, fetch_fn))
    for repo, number in PULL_REQUESTS:
        jobs[f"pr-{repo}#{number}"] = (
            lambda r=repo, n=number: _pr_summary(r, n, fetch_fn))
    for repo, number in TRIAL_ISSUES:
        jobs[f"trial-{repo}#{number}"] = (
            lambda r=repo, n=number: _issue_summary(
                r, n, fetch_fn))
    results, errors = {}, {}
    with concurrent.futures.ThreadPoolExecutor(
            max_workers=max_workers) as pool:
        futures = {pool.submit(job): name
                   for name, job in jobs.items()}
        for future in concurrent.futures.as_completed(futures):
            name = futures[future]
            try:
                results[name] = future.result()
            except RateLimited as exc:
                errors[name] = str(exc)
            except Exception as exc:  # noqa: BLE001 - report, keep sweeping
                errors[name] = f"{type(exc).__name__}: {exc}"
    return {
        "repo": results.get("repo"),
        "starter_issues": [results[f"issue-{n}"]
                           for n in STARTER_ISSUES
                           if f"issue-{n}" in results],
        "pull_requests": [results[f"pr-{r}#{n}"]
                          for r, n in PULL_REQUESTS
                          if f"pr-{r}#{n}" in results],
        "trial_issues": [results[f"trial-{r}#{n}"]
                         for r, n in TRIAL_ISSUES
                         if f"trial-{r}#{n}" in results],
        "errors": errors,
    }


def format_summary(report):
    lines = []
    repo = report.get("repo")
    if repo:
        lines.append(
            f"{repo['repo']}: {repo['stars']} stars, "
            f"{repo['forks']} forks, "
            f"{repo['open_issues']} open issues/PRs")
    lines.append("starter issues:")
    for issue in report["starter_issues"]:
        claim = (f" claimed by {', '.join(issue['assignees'])}"
                 if issue["assignees"] else " unclaimed")
        last = (f", last comment {issue['last_commenter']} "
                f"{issue['last_comment_at']}"
                if "last_commenter" in issue else "")
        lines.append(
            f"  #{issue['number']} {issue['state']}{claim}, "
            f"{issue['comments']} comments{last} "
            f"(updated {issue['updated_at']})")
    lines.append("outreach PRs:")
    for pr in report["pull_requests"]:
        lines.append(
            f"  {pr['repo']}#{pr['number']} {pr['state']}, "
            f"{pr['comments']} comments "
            f"(updated {pr['updated_at']})")
    lines.append("trial issues:")
    for issue in report["trial_issues"]:
        last = (f", last comment {issue['last_commenter']} "
                f"{issue['last_comment_at']}"
                if "last_commenter" in issue else ", no replies")
        lines.append(
            f"  {issue['repo']}#{issue['number']} "
            f"{issue['state']}, {issue['comments']} "
            f"comments{last} (updated {issue['updated_at']})")
    for name, error in sorted(report["errors"].items()):
        lines.append(f"  error {name}: {error}")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    report = collect()
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(format_summary(report))
    # Errors (incl. rate limit) mean the sweep is incomplete;
    # say so in the exit code without hiding partial results.
    return 1 if report["errors"] else 0


if __name__ == "__main__":
    sys.exit(main())
