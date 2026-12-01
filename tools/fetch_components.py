#!/usr/bin/env python3
import argparse
import json
import subprocess
from pathlib import Path

def run(*args, cwd=None):
    subprocess.run(args, cwd=cwd, check=True)

def output(*args, cwd=None):
    return subprocess.check_output(args, cwd=cwd, text=True).strip()

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lock", default="COMPONENTS.lock")
    parser.add_argument("--dest", default=".component-src")
    args = parser.parse_args()

    data = json.loads(Path(args.lock).read_text(encoding="utf-8"))
    root = Path(args.dest)
    root.mkdir(parents=True, exist_ok=True)

    for name in ("firewall", "dns"):
        entry = data["components"][name]
        sha = entry["integration_source_sha"]
        target = root / name
        url = f"https://github.com/{entry['repository']}.git"
        if not (target / ".git").exists():
            run("git", "clone", "--filter=blob:none", "--no-checkout", url, str(target))
        run("git", "fetch", "--depth=1", "origin", sha, cwd=target)
        run("git", "checkout", "--detach", "--force", sha, cwd=target)
        actual = output("git", "rev-parse", "HEAD", cwd=target)
        if actual != sha:
            raise SystemExit(f"{name}: expected {sha}, got {actual}")
        print(f"{name}: {actual}")

if __name__ == "__main__":
    main()
