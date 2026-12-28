#!/usr/bin/env python3
"""Deploy website/live to Vercel production and verify aliases.

This is the scripted form of the deploy done by hand through
the Vercel connector in earlier iterations: an inline-files
create_deployment for project "meridian", target production,
with every website/live file sent under src/ and
projectSettings.outputDirectory=src (the shape the existing
production deployment was created with; vercel.json rides
along as src/vercel.json). No secrets in code: the connector
CLI (/opt/hatch/bin/vercel, override with
MERIDIAN_VERCEL_CLI) owns auth, and the team is resolved from
list_teams unless MERIDIAN_VERCEL_TEAM_ID / --team-id is set.

Usage:
  python3 tools/deploy_site.py --dry-run      # payload summary
  python3 tools/deploy_site.py --verify-only  # aliases only
  python3 tools/deploy_site.py                # deploy + verify

Verification fetches both production aliases and requires
HTTP 200 plus the iteration/test-count strings stamped in
website/live/index.html ("641 tests. Iteration 24"), so a
stale alias fails instead of passing on a bare 200. Override
with --expect "some string" (repeatable).
"""
import argparse
import base64
import json
import os
import pathlib
import re
import subprocess
import sys
import time
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
LIVE_DIR = ROOT / "website" / "live"
ALIASES = (
    "https://meridian-alpha-jet.vercel.app/",
    "https://meridian-slm-e395.vercel.app/",
)
DEFAULT_CLI = "/opt/hatch/bin/vercel"


def collect_files(live_dir=LIVE_DIR):
    """Deployment file entries: website/live/** under src/."""
    entries = []
    for path in sorted(live_dir.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(live_dir).as_posix()
        raw = path.read_bytes()
        try:
            # Plain text keeps the connector CLI argv payload
            # under the per-argument limit; base64 inflates it
            # past 128K and exec fails with E2BIG.
            entries.append({"file": f"src/{rel}",
                            "data": raw.decode("utf-8")})
        except UnicodeDecodeError:
            entries.append({
                "file": f"src/{rel}",
                "data": base64.b64encode(raw).decode(),
                "encoding": "base64",
            })
    if not any(e["file"] == "src/index.html" for e in entries):
        raise RuntimeError(f"no index.html under {live_dir}")
    return entries


def expected_strings(live_dir=LIVE_DIR):
    """Iteration/test-count strings the live page must carry."""
    html = (live_dir / "index.html").read_text()
    match = re.search(r"(\d+) tests\. Iteration (\d+)", html)
    if not match:
        raise RuntimeError(
            "website/live/index.html has no '<n> tests. "
            "Iteration <n>' stamp to verify against")
    return [f"{match.group(1)} tests",
            f"Iteration {match.group(2)}"]


def build_payload(project="meridian", live_dir=LIVE_DIR):
    return {
        "requestBody": {
            "name": project,
            "project": project,
            "target": "production",
            "files": collect_files(live_dir),
            "projectSettings": {
                "framework": None,
                "outputDirectory": "src",
            },
        }
    }


def _cli(cli, tool, arguments):
    proc = subprocess.run(
        [cli, "call-tool", "--name", tool,
         "--arguments-json", json.dumps(arguments)],
        capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(
            f"vercel {tool} failed ({proc.returncode}): "
            f"{proc.stderr.strip() or proc.stdout.strip()}")
    return parse_tool_result(proc.stdout)


def parse_tool_result(stdout):
    """Connector CLI wraps MCP content: {content:[{text:json}]}."""
    outer = json.loads(stdout)
    if isinstance(outer, dict) and "content" in outer:
        text = outer["content"][0]["text"]
        parsed = json.loads(text)
        return parsed.get("result", parsed)
    return outer


def resolve_team_id(cli, explicit=None):
    if explicit:
        return explicit
    result = _cli(cli, "list_teams", {})
    teams = result.get("teams", [])
    if len(teams) != 1:
        raise RuntimeError(
            f"list_teams returned {len(teams)} teams; set "
            "MERIDIAN_VERCEL_TEAM_ID or --team-id")
    return teams[0]["id"]


def deploy(cli, project="meridian", team_id=None,
           live_dir=LIVE_DIR, poll_seconds=5, timeout=300):
    payload = build_payload(project, live_dir)
    payload["teamId"] = resolve_team_id(cli, team_id)
    result = _cli(cli, "create_deployment", payload)
    if isinstance(result, dict) and "result" in result:
        result = result["result"]
    if isinstance(result, dict) and "deployment" in result:
        result = result["deployment"]
    deployment_id = result.get("id") or result.get("deploymentId")
    url = result.get("url")
    print(f"deployment created: id={deployment_id} url={url}")
    if not deployment_id:
        raise RuntimeError(f"create_deployment returned no id: {result}")
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        state = _cli(cli, "get_deployment",
                     {"idOrUrl": deployment_id,
                      "teamId": payload["teamId"]})
        if isinstance(state, dict) and "deployment" in state:
            state = state["deployment"]
        status = (state.get("readyState") or state.get("status")
                  or state.get("state"))
        print(f"deployment state: {status}")
        if status in ("READY", "ready"):
            return state
        if status in ("ERROR", "CANCELED", "error", "canceled"):
            raise RuntimeError(f"deployment {status}: {state}")
        time.sleep(poll_seconds)
    raise RuntimeError(
        f"deployment {deployment_id} not READY in {timeout}s; "
        "check it before retrying (it may still complete)")


def verify_aliases(aliases=ALIASES, expected=None, fetch=None):
    """Each alias: HTTP 200 and every expected string present."""
    fetch = fetch or _fetch
    failures = []
    for alias in aliases:
        status, body = fetch(alias)
        missing = [s for s in (expected or []) if s not in body]
        ok = status == 200 and not missing
        print(f"{'ok' if ok else 'FAIL'} {alias} "
              f"status={status} missing={missing or 'none'}")
        if not ok:
            failures.append(alias)
    return failures


def _fetch(url):
    request = urllib.request.Request(
        url, headers={"User-Agent": "meridian-deploy-verify"})
    try:
        with urllib.request.urlopen(request, timeout=30) as resp:
            return resp.status, resp.read().decode(
                "utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true",
                        help="build the payload, print a summary, "
                             "deploy nothing")
    parser.add_argument("--verify-only", action="store_true",
                        help="only check the production aliases")
    parser.add_argument("--project", default="meridian")
    parser.add_argument("--team-id",
                        default=os.environ.get(
                            "MERIDIAN_VERCEL_TEAM_ID"))
    parser.add_argument("--cli", default=os.environ.get(
        "MERIDIAN_VERCEL_CLI", DEFAULT_CLI))
    parser.add_argument("--expect", action="append",
                        help="string each alias must contain "
                             "(repeatable; default: iteration + "
                             "test count from website/live)")
    args = parser.parse_args(argv)
    expected = args.expect or expected_strings()

    if args.dry_run:
        payload = build_payload(args.project)
        files = payload["requestBody"]["files"]
        total = sum(len(f["data"].encode()) for f in files)
        print(f"dry run: project={args.project} "
              f"target=production outputDirectory=src")
        for entry in files:
            size = len(entry["data"].encode())
            print(f"  {entry['file']} ({size} bytes)")
        print(f"{len(files)} files, {total} bytes; "
              f"expect on aliases: {expected}")
        return 0
    if not args.verify_only:
        if not pathlib.Path(args.cli).exists():
            print(f"vercel connector CLI not found at {args.cli}; "
                  "set MERIDIAN_VERCEL_CLI", file=sys.stderr)
            return 2
        deploy(args.cli, args.project, args.team_id)
    failures = verify_aliases(expected=expected)
    if failures:
        print(f"alias verification failed: {failures}",
              file=sys.stderr)
        return 1
    print("both aliases verified")
    return 0


if __name__ == "__main__":
    sys.exit(main())
