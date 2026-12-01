#!/usr/bin/env python3
"""Adapt exactly two standalone SceNet lifecycle assertions for nanoSUITE.

The pinned Firewall contracts remain authoritative. nanoSUITE changes only
process-level SceNet ownership, so the two assertions that literally require
backend-local sceNetInit/sceNetTerm calls are translated to the equivalent
shared-lease invariants. Every other parent assertion runs unchanged.
"""

from __future__ import annotations

import argparse
import subprocess
from pathlib import Path

FIREWALL_SHA = "f46893df0efabc1d93ce98b373a76e7d85f320cd"


def fail(message: str) -> None:
    raise SystemExit(f"adapt_firewall_contracts: {message}")


def replace_exact(path: Path, old: str, new: str, label: str) -> None:
    text = path.read_text(encoding="utf-8")
    count = text.count(old)
    if count != 1:
        fail(f"{label}: expected exactly one original assertion, found {count}")
    path.write_text(text.replace(old, new, 1), encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--firewall", required=True)
    args = parser.parse_args()

    root = Path(args.firewall).resolve()
    head = subprocess.check_output(
        ["git", "-C", str(root), "rev-parse", "HEAD"], text=True
    ).strip()
    if head != FIREWALL_SHA:
        fail(f"Firewall HEAD must be {FIREWALL_SHA}, got {head}")

    replace_exact(
        root / "tests" / "test_shutdown_contract.py",
        'self.assertLess(close.index("if(residual){"),close.index("c->net_term()"))',
        'self.assertLess(close.index("if(residual){"),'
        'close.index("suite_scenet_ps5_client_release('
        'SUITE_SCENET_CLIENT_ROUTE_GUARD)"))',
        "route residual before shared lifecycle release",
    )

    replace_exact(
        root / "tests" / "test_dual_containment_contract.py",
        'self.assertIn("stage=sceNetInit",route)',
        'self.assertIn("route-containment shared-scenet=FAILED",route)\n'
        '        self.assertIn("suite_scenet_ps5_client_acquire('
        'SUITE_SCENET_CLIENT_ROUTE_GUARD)",route)',
        "route shared SceNet admission",
    )

    print("adapted exactly two standalone SceNet lifecycle assertions")


if __name__ == "__main__":
    main()
