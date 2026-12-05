import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
AUDIT = ROOT / "tools" / "audit_install_tree.py"


class InstallTreeAuditTests(unittest.TestCase):
    def make_tree(self, root: Path) -> Path:
        tree = root / "install-tree"
        payload = tree / "data/pldmgr/payloads/local/nanosuite/nanosuite.elf"
        suite = tree / "data/nanosuite"
        firewall = suite / "firewall"

        payload.parent.mkdir(parents=True)
        firewall.mkdir(parents=True)

        payload.write_bytes(
            b"ELF\0"
            b"[nanosuite] build-commit=%s firewall-base=%s bearssl=%s startup-path=COMMON\0"
            + (b"1" * 40) + b"\0"
            + b"c3076b94a3de9a8e1c3aef2f171305d3cecbcc7e\0"
            + b"7bea48e5e850ab4cafbe68d3765cdaba13a86d6f\0"
            + b"/data/nanosuite/nanodns4096.ini\0"
            + b"/data/nanosuite/status.bin\0"
            + b"/data/nanosuite/nanosuite.log\0"
            + b"/data/nanosuite/nanosuite.lock\0"
            + b"\0" * 8192
        )

        (suite / "nanosuite.ini").write_bytes(
            (ROOT / "nanosuite.ini.example").read_bytes()
        )
        (suite / "nanodns4096.ini").write_bytes(
            (ROOT / "policy/nanodns4096.ini").read_bytes()
        )

        lock = json.loads((ROOT / "COMPONENTS.lock").read_text(encoding="utf-8"))
        lock_semantic = json.dumps(
            lock, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        lock_sha256 = hashlib.sha256(lock_semantic).hexdigest()

        manifest = {
            "schema": 2,
            "suite_source_sha": "1" * 40,
            "firewall_validated_release_sha":
                "f46893df0efabc1d93ce98b373a76e7d85f320cd",
            "firewall_integration_source_sha":
                "c3076b94a3de9a8e1c3aef2f171305d3cecbcc7e",
            "dns_validated_release_sha":
                "41e0867ff935b9effff071a86b98d5708850db29",
            "dns_integration_source_sha":
                "697e8f7c362954353ea2275dd1bde907c54d19c7",
            "ps5_sdk_sha":
                "4122b714c7e7a9449d403812b9d640bf7a55af3f",
            "bearssl_sha": "7bea48e5e850ab4cafbe68d3765cdaba13a86d6f",
            "components_lock_sha256": lock_sha256,
            "integration": "single-elf-shared-scenet-dns-worker-suite-status-v2",
            "runtime_root": "/data/nanosuite",
            "public_status": "/data/nanosuite/status.bin",
            "primary_log": "/data/nanosuite/nanosuite.log",
            "singleton_lock": "/data/nanosuite/nanosuite.lock",
        }
        (suite / "build-manifest.json").write_text(
            json.dumps(manifest), encoding="utf-8"
        )

        for name in (
            "nanofirewall.ini",
            "allowlist.ini",
            "denylist.ini",
            "allow-ip.db",
            "deny-ip.db",
        ):
            (firewall / name).write_text("x\n", encoding="utf-8")

        return tree

    def run_audit(
        self, tree: Path, expected_suite_sha: str | None = None
    ) -> subprocess.CompletedProcess[str]:
        command = [
            sys.executable,
            str(AUDIT),
            "--tree",
            str(tree),
            "--repo-root",
            str(ROOT),
        ]
        if expected_suite_sha is not None:
            command.extend(["--expected-suite-sha", expected_suite_sha])
        return subprocess.run(
            command,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            check=False,
        )

    def test_valid_integrated_tree_passes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tree = self.make_tree(Path(td))
            result = self.run_audit(tree)
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertIn("nanoSUITE offline audit: OK", result.stdout)

    def test_standalone_dns_path_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tree = self.make_tree(Path(td))
            profile = tree / "data/nanosuite/nanodns4096.ini"
            text = profile.read_text(encoding="utf-8")
            profile.write_text(
                text.replace(
                    "log=/data/nanosuite/nanosuite.log",
                    "log=/data/nanodns/nanodns.log",
                ),
                encoding="utf-8",
            )
            result = self.run_audit(tree)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("/data/nanodns", result.stdout)

    def test_root_config_drift_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tree = self.make_tree(Path(td))
            root_ini = tree / "data/nanosuite/nanosuite.ini"
            root_ini.write_text(
                root_ini.read_text(encoding="utf-8").replace(
                    "debug=0", "debug=1", 1
                ),
                encoding="utf-8",
            )
            result = self.run_audit(tree)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("nanosuite.ini differs from the canonical", result.stdout)

    def test_dns_profile_drift_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tree = self.make_tree(Path(td))
            profile = tree / "data/nanosuite/nanodns4096.ini"
            profile.write_bytes(profile.read_bytes() + b"\n# drift\n")
            result = self.run_audit(tree)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("nanodns4096.ini differs from the canonical", result.stdout)

    def test_second_payload_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tree = self.make_tree(Path(td))
            extra = tree / "data/pldmgr/payloads/local/nanodns/nanodns.elf"
            extra.parent.mkdir(parents=True)
            extra.write_bytes(b"ELF" + b"\0" * 8192)
            result = self.run_audit(tree)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("standalone component path leaked", result.stdout)

    def test_symlink_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tree = self.make_tree(Path(td))
            link = tree / "data/nanosuite/firewall/denylist-link.ini"
            link.symlink_to(tree / "data/nanosuite/firewall/denylist.ini")
            result = self.run_audit(tree)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("symlinks are forbidden", result.stdout)

    def test_manifest_must_match_expected_suite_commit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tree = self.make_tree(Path(td))
            result = self.run_audit(tree, "1" * 40)
            self.assertEqual(result.returncode, 0, result.stdout)

            result = self.run_audit(tree, "9" * 40)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("suite_source_sha does not match", result.stdout)

    def test_manifest_rejects_wrong_bearssl_source(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tree = self.make_tree(Path(td))
            manifest_path = tree / "data/nanosuite/build-manifest.json"
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest["bearssl_sha"] = "a" * 40
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            result = self.run_audit(tree)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("bearssl_sha", result.stdout)

    def test_manifest_sha_cannot_claim_a_different_final_elf(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tree = self.make_tree(Path(td))
            payload = tree / "data/pldmgr/payloads/local/nanosuite/nanosuite.elf"
            payload.write_bytes(
                payload.read_bytes().replace(b"1" * 40, b"8" * 40, 1)
            )
            result = self.run_audit(tree, "1" * 40)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("does not embed the manifest nanoSUITE", result.stdout)

    def test_firewall_manifest_sha_must_be_embedded_in_final_elf(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tree = self.make_tree(Path(td))
            payload = tree / "data/pldmgr/payloads/local/nanosuite/nanosuite.elf"
            payload.write_bytes(
                payload.read_bytes().replace(
                    b"c3076b94a3de9a8e1c3aef2f171305d3cecbcc7e",
                    b"7" * 40,
                    1,
                )
            )
            result = self.run_audit(tree)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("does not embed the manifest Firewall", result.stdout)

    def test_bearssl_manifest_sha_must_be_embedded_in_final_elf(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tree = self.make_tree(Path(td))
            payload = tree / "data/pldmgr/payloads/local/nanosuite/nanosuite.elf"
            payload.write_bytes(
                payload.read_bytes().replace(
                    b"7bea48e5e850ab4cafbe68d3765cdaba13a86d6f",
                    b"6" * 40,
                    1,
                )
            )
            result = self.run_audit(tree)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("does not embed the manifest BearSSL", result.stdout)

    def test_dns_manifest_source_must_match_component_lock(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tree = self.make_tree(Path(td))
            manifest_path = tree / "data/nanosuite/build-manifest.json"
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest["dns_integration_source_sha"] = "d" * 40
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            result = self.run_audit(tree)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("dns_integration_source_sha", result.stdout)

    def test_manifest_component_lock_digest_must_match_repo_lock(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tree = self.make_tree(Path(td))
            manifest_path = tree / "data/nanosuite/build-manifest.json"
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest["components_lock_sha256"] = "f" * 64
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            result = self.run_audit(tree)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("components_lock_sha256", result.stdout)


if __name__ == "__main__":
    unittest.main()
