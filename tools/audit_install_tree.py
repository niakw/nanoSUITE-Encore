#!/usr/bin/env python3
"""Offline audit for the generated nanoSUITE installation tree.

This is intentionally independent from the packager: it validates the final
filesystem tree that will be zipped, plus the user-facing documentation
contracts that describe that tree.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path


HEX40 = re.compile(r"^[0-9a-f]{40}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
EXPECTED_PS5_SDK_SHA = "4122b714c7e7a9449d403812b9d640bf7a55af3f"


class AuditError(RuntimeError):
    pass


def fail(message: str) -> None:
    raise AuditError(message)


def require_file(root: Path, relative: str) -> Path:
    path = root / relative
    if not path.is_file():
        fail(f"missing required file: {relative}")
    if path.stat().st_size <= 0:
        fail(f"empty required file: {relative}")
    return path


def require_dir(root: Path, relative: str) -> Path:
    path = root / relative
    if not path.is_dir():
        fail(f"missing required directory: {relative}")
    return path


def read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        fail(f"not valid UTF-8: {path}: {exc}")
    raise AssertionError("unreachable")


def assert_contains(text: str, needle: str, label: str) -> None:
    if needle not in text:
        fail(f"{label}: missing required text: {needle}")


def assert_not_contains(text: str, needle: str, label: str) -> None:
    if needle in text:
        fail(f"{label}: forbidden stale text present: {needle}")


def audit_tree(
    tree: Path,
    repo_root: Path,
    expected_suite_sha: str | None = None,
) -> None:
    if not tree.is_dir():
        fail(f"installation tree does not exist: {tree}")

    payload = require_file(
        tree, "data/pldmgr/payloads/local/nanosuite/nanosuite.elf"
    )
    root_ini = require_file(tree, "data/nanosuite/nanosuite.ini")
    dns_profile = require_file(tree, "data/nanosuite/nanodns4096.ini")
    manifest_path = require_file(tree, "data/nanosuite/build-manifest.json")
    firewall = require_dir(tree, "data/nanosuite/firewall")

    special_entries = []
    symlinks = []
    for path in tree.rglob("*"):
        relative = path.relative_to(tree).as_posix()
        if path.is_symlink():
            symlinks.append(relative)
        elif not path.is_file() and not path.is_dir():
            special_entries.append(relative)
    if symlinks:
        fail(f"symlinks are forbidden in install tree: {sorted(symlinks)}")
    if special_entries:
        fail(
            "non-regular filesystem entries are forbidden in install tree: "
            f"{sorted(special_entries)}"
        )

    for forbidden in (
        "data/pldmgr/payloads/local/nanofirewall",
        "data/pldmgr/payloads/local/nanodns",
        "data/nanofirewall",
        "data/nanodns",
    ):
        if (tree / forbidden).exists():
            fail(f"standalone component path leaked into suite tree: {forbidden}")

    elfs = sorted(p.relative_to(tree).as_posix() for p in tree.rglob("*.elf"))
    expected_elf = "data/pldmgr/payloads/local/nanosuite/nanosuite.elf"
    if elfs != [expected_elf]:
        fail(f"expected exactly one integrated ELF, got: {elfs}")

    nested_archives = sorted(
        p.relative_to(tree).as_posix()
        for p in tree.rglob("*")
        if p.is_file() and p.suffix.lower() in {".zip", ".7z", ".rar", ".tar", ".gz"}
    )
    if nested_archives:
        fail(f"nested archives are forbidden in install tree: {nested_archives}")

    # The final suite tree must not carry hidden standalone runtime paths in
    # any text/config/manifest member. Binary databases and the ELF are
    # intentionally excluded from text decoding.
    text_suffixes = {".ini", ".json", ".txt", ".md", ".log"}
    for path in sorted(p for p in tree.rglob("*") if p.is_file()):
        if path.suffix.lower() not in text_suffixes:
            continue
        relative = path.relative_to(tree).as_posix()
        text = read_text(path)
        for stale in ("/data/nanofirewall", "/data/nanodns"):
            if stale in text:
                fail(f"{relative}: stale standalone runtime path present: {stale}")

    if payload.stat().st_size < 4096:
        fail("integrated ELF is implausibly small")

    payload_bytes = payload.read_bytes()
    for required in (
        b"[nanosuite] build-commit=",
        b"/data/nanosuite/nanodns4096.ini",
        b"/data/nanosuite/status.bin",
        b"/data/nanosuite/nanosuite.log",
        b"/data/nanosuite/nanosuite.lock",
    ):
        if required not in payload_bytes:
            fail(
                "integrated ELF missing required runtime identity/path: "
                f"{required!r}"
            )

    canonical_root_ini = require_file(repo_root, "nanosuite.ini.example")
    if root_ini.read_bytes() != canonical_root_ini.read_bytes():
        fail(
            "nanosuite.ini differs from the canonical repository "
            "nanosuite.ini.example"
        )
    canonical_dns_profile = require_file(repo_root, "policy/nanodns4096.ini")
    if dns_profile.read_bytes() != canonical_dns_profile.read_bytes():
        fail(
            "nanodns4096.ini differs from the canonical repository policy"
        )

    root_text = read_text(root_ini)
    assert_contains(root_text, "[suite]", "nanosuite.ini")
    assert_contains(root_text, "[firewall]", "nanosuite.ini")
    assert_contains(root_text, "[dns]", "nanosuite.ini")
    assert_contains(
        root_text,
        "profile=/data/nanosuite/nanodns4096.ini",
        "nanosuite.ini",
    )
    assert_not_contains(root_text, "/data/nanodns/", "nanosuite.ini")
    assert_not_contains(root_text, "/data/nanofirewall/", "nanosuite.ini")

    dns_text = read_text(dns_profile)
    assert_contains(
        dns_text,
        "# Installed path: /data/nanosuite/nanodns4096.ini",
        "nanodns4096.ini",
    )
    assert_contains(
        dns_text,
        "log=/data/nanosuite/nanosuite.log",
        "nanodns4096.ini",
    )
    assert_contains(dns_text, "bind=127.0.0.1", "nanodns4096.ini")
    assert_contains(dns_text, "[upstream]", "nanodns4096.ini")
    assert_not_contains(dns_text, "/data/nanodns/", "nanodns4096.ini")
    assert_not_contains(dns_text, "/data/nanofirewall/", "nanodns4096.ini")

    required_firewall_files = (
        "nanofirewall.ini",
        "allowlist.ini",
        "denylist.ini",
        "allow-ip.db",
        "deny-ip.db",
    )
    for name in required_firewall_files:
        require_file(firewall, name)

    manifest = json.loads(read_text(manifest_path))
    lock_path = require_file(repo_root, "COMPONENTS.lock")
    lock = json.loads(read_text(lock_path))
    components = lock.get("components")
    if not isinstance(components, dict) or set(components) != {"firewall", "dns"}:
        fail("COMPONENTS.lock: expected exactly firewall and dns components")
    if not all(isinstance(components[name], dict) for name in ("firewall", "dns")):
        fail("COMPONENTS.lock: firewall and dns entries must be objects")

    expected_keys = {
        "schema",
        "suite_source_sha",
        "firewall_validated_release_sha",
        "firewall_integration_source_sha",
        "dns_validated_release_sha",
        "dns_integration_source_sha",
        "ps5_sdk_sha",
        "bearssl_sha",
        "components_lock_sha256",
        "integration",
        "runtime_root",
        "public_status",
        "primary_log",
        "singleton_lock",
    }
    if set(manifest) != expected_keys:
        fail(
            "build-manifest.json: key set mismatch: "
            f"expected {sorted(expected_keys)}, got {sorted(manifest)}"
        )

    lock_semantic = json.dumps(
        lock, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    lock_sha256 = hashlib.sha256(lock_semantic).hexdigest()

    expected_manifest = {
        "schema": 2,
        "integration": "single-elf-shared-scenet-dns-worker-suite-status-v2",
        "runtime_root": "/data/nanosuite",
        "public_status": "/data/nanosuite/status.bin",
        "primary_log": "/data/nanosuite/nanosuite.log",
        "singleton_lock": "/data/nanosuite/nanosuite.lock",
        "bearssl_sha": "7bea48e5e850ab4cafbe68d3765cdaba13a86d6f",
        "components_lock_sha256": lock_sha256,
        "ps5_sdk_sha": EXPECTED_PS5_SDK_SHA,
        "firewall_validated_release_sha":
            components["firewall"].get("validated_release_sha"),
        "firewall_integration_source_sha":
            components["firewall"].get("integration_source_sha"),
        "dns_validated_release_sha":
            components["dns"].get("validated_release_sha"),
        "dns_integration_source_sha":
            components["dns"].get("integration_source_sha"),
    }
    for key, expected in expected_manifest.items():
        if manifest.get(key) != expected:
            fail(
                f"build-manifest.json: {key}={manifest.get(key)!r}, "
                f"expected {expected!r}"
            )

    lock_digest = manifest.get("components_lock_sha256")
    if not isinstance(lock_digest, str) or not HEX64.fullmatch(lock_digest):
        fail(
            "build-manifest.json: invalid 64-hex SHA for "
            f"components_lock_sha256: {lock_digest!r}"
        )

    for key in (
        "suite_source_sha",
        "firewall_validated_release_sha",
        "firewall_integration_source_sha",
        "dns_validated_release_sha",
        "dns_integration_source_sha",
        "ps5_sdk_sha",
        "bearssl_sha",
    ):
        value = manifest.get(key)
        if not isinstance(value, str) or not HEX40.fullmatch(value):
            fail(f"build-manifest.json: invalid 40-hex SHA for {key}: {value!r}")

    suite_sha = manifest["suite_source_sha"]
    if suite_sha.encode("ascii") not in payload_bytes:
        fail(
            "integrated ELF does not embed the manifest nanoSUITE source SHA "
            f"{suite_sha}"
        )

    if expected_suite_sha is not None:
        if not HEX40.fullmatch(expected_suite_sha):
            fail(f"invalid expected suite SHA: {expected_suite_sha!r}")
        if manifest.get("suite_source_sha") != expected_suite_sha:
            fail(
                "build-manifest.json: suite_source_sha does not match "
                f"candidate commit {expected_suite_sha}"
            )
        if expected_suite_sha.encode("ascii") not in payload_bytes:
            fail(
                "integrated ELF does not embed the expected nanoSUITE "
                f"candidate SHA {expected_suite_sha}"
            )

    firewall_sha = manifest["firewall_integration_source_sha"]
    if firewall_sha.encode("ascii") not in payload_bytes:
        fail(
            "integrated ELF does not embed the manifest Firewall source SHA "
            f"{firewall_sha}"
        )
    bearssl_sha = manifest["bearssl_sha"]
    if bearssl_sha.encode("ascii") not in payload_bytes:
        fail(
            "integrated ELF does not embed the manifest BearSSL source SHA "
            f"{bearssl_sha}"
        )


def audit_docs(repo_root: Path) -> None:
    documents = {
        "README.md": (
            "No public release yet",
            "one integrated PS5 ELF",
            "/data/nanosuite/status.bin",
            "firmware 13.60",
            "Firewall HTTPS updater stop/join",
            "legacy-resident guard",
            "read-only AuthID diagnostics",
            "BearSSL TLS source",
        ),
        "docs/INSTALL.md": (
            "Do not run standalone nanoFIREWALL or standalone nanoDNS",
            "127.0.0.1",
            "13.60",
            "update worker drains/releases its SceNet lease first",
            "exit code `22`",
            "stale **unlocked** lock file",
            "mutation=NONE admission=LISTENER_CAPABILITY",
            "diagnostic only",
        ),
        "docs/ARCHITECTURE.md": (
            "one sceNetInit",
            "DNS worker stop and join",
            "/data/nanosuite/nanosuite.ini",
            "request Firewall HTTPS updater stop and join it",
            "F_GETLK",
            "never calls `kernel_set_ucred_authid`",
        ),
        "SECURITY.md": (
            "nanoSUITE",
            "13.60",
            "integrated binary",
            "updater is joined and its lease released before DNS teardown",
            "record locks with `F_GETLK`",
            "never rewrites the process AuthID",
            "not admission authority",
        ),
    }

    for relative, needles in documents.items():
        path = require_file(repo_root, relative)
        text = read_text(path)
        for needle in needles:
            assert_contains(text, needle, relative)

    readme = read_text(repo_root / "README.md")
    install = read_text(repo_root / "docs/INSTALL.md")
    for label, text in (("README.md", readme), ("docs/INSTALL.md", install)):
        assert_not_contains(
            text,
            "/data/pldmgr/payloads/local/nanofirewall/nanofirewall.elf",
            label,
        )
        assert_not_contains(
            text,
            "/data/pldmgr/payloads/local/nanodns/nanodns.elf",
            label,
        )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--tree", required=True, type=Path)
    parser.add_argument("--repo-root", default=Path("."), type=Path)
    parser.add_argument("--expected-suite-sha")
    args = parser.parse_args()

    try:
        repo_root = args.repo_root.resolve()
        audit_tree(args.tree.resolve(), repo_root, args.expected_suite_sha)
        audit_docs(repo_root)
    except (AuditError, json.JSONDecodeError) as exc:
        print(f"nanoSUITE offline audit: FAILED: {exc}")
        return 1

    print("nanoSUITE offline audit: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
