#!/usr/bin/env python3
"""Helper to commit, push, create a GitHub PR against develop, and merge it with retries."""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]


def run(cmd: list[str], retries: int = 4) -> str:
    env = os.environ.copy()
    env["PATH"] = os.path.expanduser("~/.local/bin") + ":" + env.get("PATH", "")
    for attempt in range(1, retries + 1):
        res = subprocess.run(cmd, cwd=REPO, env=env, text=True, capture_output=True)
        if res.returncode == 0:
            if res.stdout:
                print(res.stdout.strip())
            return res.stdout.strip()
        if attempt < retries and ("gh" in cmd[0] or "push" in cmd or "pull" in cmd):
            print(f"[retry {attempt}/{retries}] {' '.join(cmd)}: {res.stderr.strip()}", file=sys.stderr)
            time.sleep(4)
        else:
            raise RuntimeError(f"Command failed ({res.returncode}): {' '.join(cmd)}\n{res.stderr}")
    return ""


def land_pr(branch: str, title: str, paths: list[str], body: str | None = None) -> None:
    run(["git", "checkout", "develop"], retries=1)
    run(["git", "checkout", "-b", branch], retries=1)
    run(["git", "add"] + paths, retries=1)
    run(["git", "commit", "-m", title], retries=1)
    run(["git", "push", "-u", "origin", branch])
    run(["gh", "pr", "create", "--base", "develop", "--head", branch, "--title", title, "--body", body or title])
    run(["gh", "pr", "merge", "--merge", "--delete-branch"])
    run(["git", "checkout", "develop"], retries=1)
    run(["git", "pull", "origin", "develop"])


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--branch", required=True)
    parser.add_argument("--title", required=True)
    parser.add_argument("--body", default=None)
    parser.add_argument("paths", nargs="+")
    args = parser.parse_args()
    land_pr(args.branch, args.title, args.paths, args.body)


if __name__ == "__main__":
    main()
