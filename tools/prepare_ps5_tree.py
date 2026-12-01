#!/usr/bin/env python3
"""Prepare a pinned nanoFIREWALL tree for the first single-ELF nanoSUITE build."""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
from pathlib import Path

FIREWALL_SHA = "f46893df0efabc1d93ce98b373a76e7d85f320cd"

SUITE_FILES = [
    "component_api.h",
    "dns_mask.h",
    "dns_policy.h",
    "dns_policy.c",
    "dns_config.h",
    "dns_config.c",
    "dns_wire.h",
    "dns_wire.c",
    "dns_upstream.h",
    "dns_upstream.c",
    "dns_request.h",
    "dns_request.c",
    "dns_engine.h",
    "dns_engine.c",
    "suite_dns_bridge.h",
    "suite_dns_bridge.c",
    "suite_privilege_ps5.h",
    "suite_privilege_ps5.c",
]

SUITE_C_SOURCES = [
    "src/nanosuite/dns_policy.c",
    "src/nanosuite/dns_config.c",
    "src/nanosuite/dns_wire.c",
    "src/nanosuite/dns_upstream.c",
    "src/nanosuite/dns_request.c",
    "src/nanosuite/dns_engine.c",
    "src/nanosuite/suite_dns_bridge.c",
    "src/nanosuite/suite_privilege_ps5.c",
]


def fail(message: str) -> None:
    raise SystemExit(f"prepare_ps5_tree: {message}")


def replace_once(text: str, old: str, new: str, label: str) -> str:
    count = text.count(old)
    if count != 1:
        fail(f"{label}: expected exactly one marker, found {count}")
    return text.replace(old, new, 1)


def git_head(path: Path) -> str:
    return subprocess.check_output(
        ["git", "-C", str(path), "rev-parse", "HEAD"], text=True
    ).strip()


def copy_suite_sources(suite: Path, firewall: Path) -> None:
    dest = firewall / "src" / "nanosuite"
    generated = dest / "generated"
    generated.mkdir(parents=True, exist_ok=True)

    for name in SUITE_FILES:
        src = suite / "src" / name
        if not src.is_file():
            fail(f"missing suite source {src}")
        shutil.copy2(src, dest / name)

    inc = suite / "src" / "generated" / "dns_mandatory_masks.inc"
    if not inc.is_file():
        fail(f"missing generated policy {inc}")
    shutil.copy2(inc, generated / inc.name)


def patch_runtime_paths(firewall: Path) -> None:
    path = firewall / "src" / "ps5_runtime_io.h"
    text = path.read_text(encoding="utf-8")
    text = replace_once(
        text,
        '#define NF_PS5_RUNTIME_DIR "/data/nanofirewall"',
        '#define NF_PS5_RUNTIME_DIR "/data/nanosuite/firewall"',
        "runtime directory",
    )
    path.write_text(text, encoding="utf-8")


def patch_makefile(firewall: Path) -> None:
    path = firewall / "Makefile"
    text = path.read_text(encoding="utf-8")

    text = replace_once(
        text,
        "BUILD_SHA := $(shell git rev-parse HEAD)\n",
        "BUILD_SHA := $(shell git rev-parse HEAD)\n"
        "SUITE_BUILD_SHA ?= unknown\n",
        "suite build sha",
    )

    marker = "\n\nall:"
    if marker not in text:
        fail("Makefile all target marker missing")

    suite_block = (
        "\n\nNANOSUITE_SOURCES := " + " ".join(SUITE_C_SOURCES) + "\n"
        "RUNTIME_SOURCES += $(NANOSUITE_SOURCES)"
    )
    text = text.replace(marker, suite_block + marker, 1)

    text = replace_once(
        text,
        "-DNF_BUILD_SHA='\"$(BUILD_SHA)\"' -DNF_IPFW_PROBE_EMBEDDED",
        "-DNF_BUILD_SHA='\"$(BUILD_SHA)\"' "
        "-DNF_SUITE_BUILD_SHA='\"$(SUITE_BUILD_SHA)\"' "
        "-DNF_IPFW_PROBE_EMBEDDED",
        "runtime compile defines",
    )

    path.write_text(text, encoding="utf-8")


def patch_runtime_main(firewall: Path) -> None:
    path = firewall / "src" / "runtime_main.c"
    text = path.read_text(encoding="utf-8")

    text = replace_once(
        text,
        '#include "selective_probe_errno.h"\n',
        '#include "selective_probe_errno.h"\n'
        '#include "nanosuite/suite_dns_bridge.h"\n'
        '#include "nanosuite/suite_privilege_ps5.h"\n',
        "suite includes",
    )

    text = replace_once(
        text,
        '#define NF_BUILD_SHA "unknown"\n#endif\n',
        '#define NF_BUILD_SHA "unknown"\n#endif\n'
        '#ifndef NF_SUITE_BUILD_SHA\n'
        '#define NF_SUITE_BUILD_SHA "unknown"\n'
        '#endif\n',
        "suite build define",
    )

    vars_marker = (
        "    nf_status_policy_kind status_assurance =\n"
        "        qualified ? NF_STATUS_POLICY_PACKET_FILTER_V1 : NF_STATUS_POLICY_NONE;\n"
    )
    vars_insert = vars_marker + (
        "    suite_dns_bridge suite_dns;\n"
        "    suite_dns_bridge_init(&suite_dns, SUITE_DNS_DEFAULT_PROFILE, 53u);\n"
        "    int suite_dns_privileged = "
        "suite_ps5_prepare_network_privileges() == 0;\n"
        "    int suite_dns_last = -99;\n"
        "    nf_log_printf(\"[nanosuite] build-commit=%s firewall-base=%s "
        "dns-profile=%s authid=%s\\n\",\n"
        "                  NF_SUITE_BUILD_SHA,NF_BUILD_SHA,"
        "SUITE_DNS_DEFAULT_PROFILE,\n"
        "                  suite_dns_privileged?\"READY\":\"FAILED\");\n"
    )
    text = replace_once(text, vars_marker, vars_insert, "suite runtime variables")

    start_marker = (
        "    (void)publish_packet_status(app, result, &runtime, "
        "sequence++,status_assurance);\n"
    )
    start_block = (
        "    if(g_running&&result==NF_PACKET_RUNTIME_OK){\n"
        "        int dns_rc=suite_dns_privileged?"
        "suite_dns_bridge_start(&suite_dns):1;\n"
        "        suite_dns_last=dns_rc;\n"
        "        if(dns_rc==0){\n"
        "            suite_dns_status dns_status={0};\n"
        "            if(suite_dns_bridge_status(&suite_dns,&dns_status)==0)\n"
        "                nf_log_printf(\"[nanosuite] dns=VERIFIED "
        "ipv4-port=%u ipv6=%u mandatory=%zu dynamic=%zu "
        "deduplicated=%zu worker=%u\\n\",\n"
        "                    (unsigned)dns_status.bound_port4,"
        "(unsigned)dns_status.ipv6_listener_active,\n"
        "                    dns_status.mandatory_rule_count,"
        "dns_status.dynamic_rule_count,\n"
        "                    dns_status.mandatory_duplicates_skipped,"
        "(unsigned)dns_status.worker_alive);\n"
        "        }else{\n"
        "            nf_log_printf(\"[nanosuite] dns=DEGRADED "
        "reason=%s firewall=RETAINED retry=ENABLED\\n\",\n"
        "                          suite_dns_privileged?"
        "\"DNS_START_NOT_VERIFIED\":\"AUTHID_PREP_FAILED\");\n"
        "        }\n"
        "    }\n\n"
        + start_marker
    )
    text = replace_once(text, start_marker, start_block, "DNS startup injection")

    loop_marker = (
        "    while (g_running) {\n"
        "        sleep_ms(policy->runtime.reconcile_ms);\n"
        "        if (!g_running)\n"
        "            break;\n\n"
        "        if (result==NF_PACKET_RUNTIME_OK) {\n"
    )
    loop_block = (
        "    while (g_running) {\n"
        "        sleep_ms(policy->runtime.reconcile_ms);\n"
        "        if (!g_running)\n"
        "            break;\n\n"
        "        if(result==NF_PACKET_RUNTIME_OK&&suite_dns_privileged){\n"
        "            int dns_rc=suite_dns_bridge_tick(&suite_dns);\n"
        "            if(dns_rc!=suite_dns_last){\n"
        "                nf_log_printf(\"[nanosuite] dns-runtime=%s "
        "firewall=UNCHANGED\\n\",\n"
        "                              dns_rc==0?\"VERIFIED\":"
        "dns_rc>0?\"DEGRADED_RETRYING\":\"COMPROMISED\");\n"
        "                suite_dns_last=dns_rc;\n"
        "            }\n"
        "        }\n\n"
        "        if (result==NF_PACKET_RUNTIME_OK) {\n"
    )
    text = replace_once(text, loop_marker, loop_block, "DNS tick injection")

    stop_marker = (
        "    if(sce_dump_active){\n"
        "        nf_sce_net_dump_poll(&backend.table);\n"
    )
    stop_block = (
        "    {\n"
        "        int dns_stop=suite_dns_bridge_stop(&suite_dns);\n"
        "        if(dns_stop!=0){\n"
        "            nf_log_puts(\"[nanosuite] shutdown: DNS worker "
        "teardown COMPROMISED; retaining fail-closed firewall state\");\n"
        "            result=NF_PACKET_RUNTIME_COMPROMISED;\n"
        "        }else{\n"
        "            nf_log_puts(\"[nanosuite] shutdown: DNS worker "
        "drained before firewall teardown\");\n"
        "        }\n"
        "    }\n\n"
        + stop_marker
    )
    text = replace_once(text, stop_marker, stop_block, "DNS shutdown injection")

    text = replace_once(
        text,
        'syscall(SYS_thr_set_name,-1,"nanofirewall")',
        'syscall(SYS_thr_set_name,-1,"nanosuite")',
        "process thread label",
    )
    text = replace_once(
        text,
        'process-label=nanofirewall thread-name-rc=',
        'process-label=nanosuite thread-name-rc=',
        "process label log",
    )

    path.write_text(text, encoding="utf-8")


def write_manifest(suite: Path, firewall: Path) -> None:
    manifest = {
        "schema": 1,
        "firewall_base_sha": FIREWALL_SHA,
        "suite_source_sha": git_head(suite),
        "integration": "single-elf-dns-worker-v1",
        "runtime_root": "/data/nanosuite",
    }
    out = firewall / "nanosuite-build-manifest.json"
    out.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--firewall", required=True)
    parser.add_argument("--suite", default=".")
    args = parser.parse_args()

    firewall = Path(args.firewall).resolve()
    suite = Path(args.suite).resolve()

    if git_head(firewall) != FIREWALL_SHA:
        fail(f"firewall HEAD must be {FIREWALL_SHA}")
    if not (suite / "COMPONENTS.lock").is_file():
        fail("suite root missing COMPONENTS.lock")

    copy_suite_sources(suite, firewall)
    patch_runtime_paths(firewall)
    patch_makefile(firewall)
    patch_runtime_main(firewall)
    write_manifest(suite, firewall)

    runtime = (firewall / "src" / "runtime_main.c").read_text(encoding="utf-8")
    if runtime.count("suite_dns_bridge_start(&suite_dns)") != 1:
        fail("DNS start injection count mismatch")
    if runtime.count("suite_dns_bridge_stop(&suite_dns)") != 1:
        fail("DNS stop injection count mismatch")
    if runtime.index("suite_dns_bridge_stop(&suite_dns)") > runtime.index(
        "nf_native_selective_route_ps5_restore(&native_selective)",
        runtime.index("shutdown: update worker drained"),
    ):
        fail("DNS teardown must precede selective route restoration")

    engine = (firewall / "src" / "nanosuite" / "dns_engine.c").read_text(
        encoding="utf-8"
    )
    for forbidden in ("sceNetInit", "sceNetTerm", "sigaction(", "resident.lock"):
        if forbidden in engine:
            fail(f"DNS engine unexpectedly owns process/network lifecycle: {forbidden}")

    print("prepared nanoSUITE PS5 integration tree")
    print("firewall:", FIREWALL_SHA)
    print("suite:", git_head(suite))


if __name__ == "__main__":
    main()
