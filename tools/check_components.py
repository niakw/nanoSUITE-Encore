#!/usr/bin/env python3
import hashlib
import json
import re
import sys
from pathlib import Path

SHA_RE = re.compile(r"^[0-9a-f]{40}$")
DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
REQUIRED = {"firewall", "dns"}

def fail(msg):
    raise SystemExit(f"COMPONENTS.lock: {msg}")

def main():
    path = Path(sys.argv[1] if len(sys.argv) > 1 else "COMPONENTS.lock")
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("schema") != 1:
        fail("unsupported schema")
    components = data.get("components")
    if set(components or {}) != REQUIRED:
        fail("must pin exactly firewall and dns")
    for name in sorted(REQUIRED):
        c = components[name]
        for key in ("repository", "release_tag", "validated_release_sha",
                    "integration_source_sha", "artifact",
                    "artifact_sha256", "license"):
            if not c.get(key):
                fail(f"{name}.{key} missing")
        if not SHA_RE.fullmatch(c["validated_release_sha"]):
            fail(f"{name}.validated_release_sha invalid")
        if not SHA_RE.fullmatch(c["integration_source_sha"]):
            fail(f"{name}.integration_source_sha invalid")
        if not DIGEST_RE.fullmatch(c["artifact_sha256"]):
            fail(f"{name}.artifact_sha256 invalid")
        if c["license"] != "GPL-3.0":
            fail(f"{name}.license must remain GPL-3.0")
    canonical = json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
    print("components lock: OK")
    print("lock semantic sha256:", hashlib.sha256(canonical).hexdigest())

if __name__ == "__main__":
    main()
