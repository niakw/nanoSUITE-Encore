#!/usr/bin/env python3
import hashlib
import json
import re
import sys
from pathlib import Path

SHA_RE = re.compile(r"^[0-9a-f]{40}$")
DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
REQUIRED = {"firewall", "dns"}
EXPECTED_TOP_LEVEL = {
    "suite_project": "niakw/nanoSUITE-Encore",
    "target": "PS5",
    "initial_firmware_evidence": "13.60",
}
EXPECTED_COMPONENTS = {
    "firewall": {
        "repository": "niakw/nanoFIREWALL-Encore",
        "release_tag": "v0.1.1",
        "validated_release_sha": "f46893df0efabc1d93ce98b373a76e7d85f320cd",
        "integration_source_sha": "571c3b7097ba3b9ae773f36ca414cb00c8e8acdf",
        "artifact": "nanoFirewall-Encore-v0.1.1-PS5-13.60.zip",
        "artifact_sha256": "ffd10be91bcdedba409611be05556f38ca119761252c73012114155108aa604c",
        "license": "GPL-3.0",
        "note": "integration source carries parser-bounds hardening beyond validated v0.1.1; nanoSUITE inherits no additional hardware qualification from that delta",
    },
    "dns": {
        "repository": "niakw/nanoDNS-Encore",
        "release_tag": "v0.4-13.60.4",
        "validated_release_sha": "41e0867ff935b9effff071a86b98d5708850db29",
        "integration_source_sha": "697e8f7c362954353ea2275dd1bde907c54d19c7",
        "artifact": "nanodns-13.60-v0.4-13.60.4-install.zip",
        "artifact_sha256": "a4d4fb2bf52b3fd91dc71ddff973f59d1edd4af420bee9bbfb9bc9a7ac0b7155",
        "license": "GPL-3.0",
        "note": "integration source is ahead of the validated release; nanoSUITE inherits no hardware qualification from that delta",
    },
}

def fail(msg):
    raise SystemExit(f"COMPONENTS.lock: {msg}")

def main():
    path = Path(sys.argv[1] if len(sys.argv) > 1 else "COMPONENTS.lock")
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("schema") != 1:
        fail("unsupported schema")
    expected_top_keys = {"schema", "components", *EXPECTED_TOP_LEVEL}
    if set(data) != expected_top_keys:
        fail(
            "top-level keys drifted from canonical set: "
            f"expected {sorted(expected_top_keys)}, got {sorted(data)}"
        )
    for key, expected in EXPECTED_TOP_LEVEL.items():
        if data.get(key) != expected:
            fail(f"{key} must remain {expected!r}")
    components = data.get("components")
    if not isinstance(components, dict) or set(components) != REQUIRED:
        fail("components must be an object pinning exactly firewall and dns")
    for name in sorted(REQUIRED):
        c = components[name]
        if not isinstance(c, dict):
            fail(f"{name} must be an object")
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
        expected = EXPECTED_COMPONENTS[name]
        if set(c) != set(expected):
            fail(
                f"{name} keys drifted from canonical set: "
                f"expected {sorted(expected)}, got {sorted(c)}"
            )
        for key, expected_value in expected.items():
            if c.get(key) != expected_value:
                fail(
                    f"{name}.{key} drifted from the canonical pinned "
                    f"value {expected_value!r}"
                )
    canonical = json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
    print("components lock: OK")
    print("lock semantic sha256:", hashlib.sha256(canonical).hexdigest())

if __name__ == "__main__":
    main()
