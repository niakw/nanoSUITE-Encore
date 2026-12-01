#!/usr/bin/env python3
"""Prepare a pinned nanoFIREWALL tree for the first single-ELF nanoSUITE build."""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

FIREWALL_SHA = "f46893df0efabc1d93ce98b373a76e7d85f320cd"
DNS_INTEGRATION_SHA = "697e8f7c362954353ea2275dd1bde907c54d19c7"
PS5_SDK_SHA = "4122b714c7e7a9449d403812b9d640bf7a55af3f"
BEARSSL_SHA = "7bea48e5e850ab4cafbe68d3765cdaba13a86d6f"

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
    "suite_dns_supervisor.h",
    "suite_dns_supervisor.c",
    "suite_privilege_ps5.h",
    "suite_privilege_ps5.c",
    "suite_net_owner.h",
    "suite_net_owner.c",
    "suite_scenet_ps5.h",
    "suite_scenet_ps5.c",
    "suite_config.h",
    "suite_config.c",
    "suite_status_wire.h",
    "suite_status_wire.c",
    "suite_status_ps5.h",
    "suite_status_ps5.c",
    "suite_legacy_guard.h",
    "suite_legacy_guard.c",
]

SUITE_C_SOURCES = [
    "src/nanosuite/dns_policy.c",
    "src/nanosuite/dns_config.c",
    "src/nanosuite/dns_wire.c",
    "src/nanosuite/dns_upstream.c",
    "src/nanosuite/dns_request.c",
    "src/nanosuite/dns_engine.c",
    "src/nanosuite/suite_dns_bridge.c",
    "src/nanosuite/suite_dns_supervisor.c",
    "src/nanosuite/suite_privilege_ps5.c",
    "src/nanosuite/suite_net_owner.c",
    "src/nanosuite/suite_scenet_ps5.c",
    "src/nanosuite/suite_config.c",
    "src/nanosuite/suite_status_wire.c",
    "src/nanosuite/suite_status_ps5.c",
    "src/nanosuite/suite_legacy_guard.c",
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


def require_clean_tracked_tree(path: Path, label: str) -> None:
    for args in (
        ["git", "-C", str(path), "diff", "--quiet", "--"],
        ["git", "-C", str(path), "diff", "--cached", "--quiet", "--"],
    ):
        rc = subprocess.run(args, check=False).returncode
        if rc != 0:
            fail(
                f"{label} has tracked modifications; refusing to stamp "
                "a clean commit SHA onto dirty source"
            )


def validate_component_lock(suite: Path) -> None:
    checker = suite / "tools" / "check_components.py"
    if not checker.is_file():
        fail("suite root missing tools/check_components.py")
    rc = subprocess.run(
        [sys.executable, str(checker), str(suite / "COMPONENTS.lock")],
        cwd=suite,
        check=False,
    ).returncode
    if rc != 0:
        fail("COMPONENTS.lock failed canonical validation")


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

    text = replace_once(
        text,
        '#define NF_PS5_LOCK_PATH NF_PS5_RUNTIME_DIR "/nanofirewall.lock"',
        '#define NF_PS5_LOCK_PATH "/data/nanosuite/nanosuite.lock"',
        "suite singleton lock",
    )
    path.write_text(text, encoding="utf-8")


def patch_makefile(firewall: Path) -> None:
    path = firewall / "Makefile"
    text = path.read_text(encoding="utf-8")

    text = replace_once(
        text,
        "BUILD_SHA := $(shell git rev-parse HEAD)\n",
        "BUILD_SHA := $(shell git rev-parse HEAD)\n"
        "SUITE_BUILD_SHA ?= unknown\n"
        f"BEARSSL_BUILD_SHA := {BEARSSL_SHA}\n",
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
        "-DNF_BEARSSL_BUILD_SHA='\"$(BEARSSL_BUILD_SHA)\"' "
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
        '#include "nanosuite/suite_dns_supervisor.h"\n'
        '#include "nanosuite/suite_privilege_ps5.h"\n'
        '#include "nanosuite/suite_scenet_ps5.h"\n'
        '#include "nanosuite/suite_config.h"\n'
        '#include "nanosuite/suite_status_ps5.h"\n'
        '#include "nanosuite/suite_legacy_guard.h"\n'
        '\n'
        '_Static_assert(NF_STATE_OBSERVE == SUITE_STATUS_FIREWALL_STATE_OBSERVE, "Firewall state wire drift");\n'
        '_Static_assert(NF_STATE_APPLYING == SUITE_STATUS_FIREWALL_STATE_APPLYING, "Firewall state wire drift");\n'
        '_Static_assert(NF_STATE_VERIFYING == SUITE_STATUS_FIREWALL_STATE_VERIFYING, "Firewall state wire drift");\n'
        '_Static_assert(NF_STATE_VERIFIED == SUITE_STATUS_FIREWALL_STATE_VERIFIED, "Firewall state wire drift");\n'
        '_Static_assert(NF_STATE_RESTORING == SUITE_STATUS_FIREWALL_STATE_RESTORING, "Firewall state wire drift");\n'
        '_Static_assert(NF_STATE_RESTORED == SUITE_STATUS_FIREWALL_STATE_RESTORED, "Firewall state wire drift");\n'
        '_Static_assert(NF_STATE_DEGRADED == SUITE_STATUS_FIREWALL_STATE_DEGRADED, "Firewall state wire drift");\n'
        '_Static_assert(NF_STATUS_POLICY_NONE == SUITE_STATUS_FIREWALL_ASSURANCE_NONE, "Firewall assurance wire drift");\n'
        '_Static_assert(NF_STATUS_POLICY_ROUTE_ISOLATION_V1 == SUITE_STATUS_FIREWALL_ASSURANCE_ROUTE_ISOLATION_V1, "Firewall assurance wire drift");\n'
        '_Static_assert(NF_STATUS_POLICY_PACKET_FILTER_V1 == SUITE_STATUS_FIREWALL_ASSURANCE_PACKET_FILTER_V1, "Firewall assurance wire drift");\n'
        '_Static_assert(NF_STATUS_POLICY_NATIVE_SELECTIVE_V1 == SUITE_STATUS_FIREWALL_ASSURANCE_NATIVE_SELECTIVE_V1, "Firewall assurance wire drift");\n',
        "suite includes and status wire ABI assertions",
    )

    text = replace_once(
        text,
        '#define NF_BUILD_SHA "unknown"\n#endif\n',
        '#define NF_BUILD_SHA "unknown"\n#endif\n'
        '#ifndef NF_SUITE_BUILD_SHA\n'
        '#define NF_SUITE_BUILD_SHA "unknown"\n'
        '#endif\n'
        '#ifndef NF_BEARSSL_BUILD_SHA\n'
        '#define NF_BEARSSL_BUILD_SHA "unknown"\n'
        '#endif\n',
        "suite build define",
    )

    text = replace_once(
        text,
        "#define NF_EXIT_WORKER_STALLED 18\n",
        "#define NF_EXIT_WORKER_STALLED 18\n"
        "#define NF_EXIT_SUITE_DNS_STALLED 21\n"
        "#define NF_EXIT_SUITE_LEGACY_CONFLICT 22\n"
        "#define NF_EXIT_SUITE_STATUS_UNSAFE 23\n",
        "suite extended exit codes",
    )

    text = replace_once(
        text,
        "static atomic_int worker_stop = ATOMIC_VAR_INIT(0);\n",
        "static atomic_int worker_stop = ATOMIC_VAR_INIT(0);\n"

        "static int g_suite_scenet_opened = 0;\n"
        "static suite_config g_suite_config;\n"
        "static int g_suite_config_loaded = 0;\n"
        "static suite_status_ps5_context g_suite_status;\n"
        "static int g_suite_status_ready = 0;\n"
        "static int g_suite_status_unsafe = 0;\n"
        "static uint64_t g_suite_status_sequence = 1;\n",
        "suite global state",
    )

    signal_marker = (
        "static void on_signal(int signal_number) {\n"
        "    (void)signal_number;\n"
        "    g_running = 0;\n"
        "}\n"
    )
    signal_insert = signal_marker + (
        "\nstatic int suite_scenet_finalize(const char *phase) {\n"
        "    if(!g_suite_scenet_opened)return 0;\n"
        "    int term_raw=0;\n"
        "    suite_scenet_result rc=suite_scenet_ps5_close(&term_raw);\n"
        "    nf_log_printf(\"[nanosuite] scenet-close phase=%s result=%s "
        "term-raw=0x%08x active-clients=%u\\n\",\n"
        "                  phase,suite_scenet_result_name(rc),(unsigned)term_raw,\n"
        "                  (unsigned)suite_scenet_ps5_active_clients());\n"
        "    if(rc==SUITE_SCENET_OK){g_suite_scenet_opened=0;return 0;}\n"
        "    return -1;\n"
        "}\n"
        "\nstatic uint64_t monotonic_ms(void);\n"
        "\nstatic int suite_global_status_preflight_clear(\n"
        "    uint64_t boot_sec,uint64_t boot_usec){\n"
        "    suite_status_ps5_context preflight;\n"
        "    if(suite_status_ps5_init(&preflight,\"/data/nanosuite\",\"status.bin\",\n"
        "                             boot_sec,boot_usec,2000u)!=0)\n"
        "        return -1;\n"
        "    return suite_status_ps5_remove(&preflight);\n"
        "}\n"
        "\nstatic int suite_global_status_remove_checked(const char *phase){\n"
        "    if(g_suite_status_unsafe){\n"
        "        nf_log_printf(\"[nanosuite] global-status=UNSAFE phase=%s removal=NOT_RETRIED\\n\",phase);\n"
        "        return -1;\n"
        "    }\n"
        "    if(!g_suite_status_ready)return 0;\n"
        "    if(suite_status_ps5_remove(&g_suite_status)!=0){\n"
        "        g_suite_status_unsafe=1;\n"
        "        g_running=0;\n"
        "        nf_log_printf(\"[nanosuite] global-status=REMOVE_FAILED phase=%s protection=RETAIN_FAIL_CLOSED\\n\",phase);\n"
        "        return -1;\n"
        "    }\n"
        "    g_suite_status_ready=0;\n"
        "    nf_log_printf(\"[nanosuite] global-status=REMOVED phase=%s\\n\",phase);\n"
        "    return 0;\n"
        "}\n"
        "\nstatic void suite_global_status_begin(\n"
        "    uint64_t boot_sec,uint64_t boot_usec,uint32_t heartbeat_ms){\n"
        "    g_suite_status_sequence=1;\n"
        "    g_suite_status_unsafe=0;\n"
        "    g_suite_status_ready=suite_status_ps5_init(\n"
        "        &g_suite_status,\"/data/nanosuite\",\"status.bin\",\n"
        "        boot_sec,boot_usec,heartbeat_ms)==0;\n"
        "    if(g_suite_status_ready){\n"
        "        nf_log_puts(\"[nanosuite] global-status=READY path=/data/nanosuite/status.bin stale-preflight=CLEAR\");\n"
        "    }else{\n"
        "        g_suite_status_unsafe=1;\n"
        "        g_running=0;\n"
        "        nf_log_puts(\"[nanosuite] global-status=UNAVAILABLE protection=RETAIN_FAIL_CLOSED\");\n"
        "    }\n"
        "}\n"
        "\nstatic int suite_publish_global_status_values(\n"
        "    uint8_t firewall_state,uint8_t firewall_assurance,\n"
        "    int firewall_compromised,int dns_enabled,int dns_last,\n"
        "    suite_dns_bridge *dns){\n"
        "    if(!g_suite_status_ready)return 0;\n"
        "    suite_status_record record={0};\n"
        "    suite_dns_status dns_status={0};\n"
        "    record.firewall_state=firewall_state;\n"
        "    record.firewall_assurance=firewall_assurance;\n"
        "    if(!dns_enabled){\n"
        "        record.dns_state=SUITE_STATUS_DNS_DISABLED;\n"
        "    }else{\n"
        "        int dns_status_ok=dns&&suite_dns_bridge_status(dns,&dns_status)==0;\n"
        "        record.flags|=SUITE_STATUS_FLAG_DNS_ENABLED;\n"
        "        if(dns_status_ok){\n"
        "            if(dns_status.worker_alive)record.flags|=SUITE_STATUS_FLAG_DNS_WORKER;\n"
        "            if(dns_status.ipv4_listener_active)record.flags|=SUITE_STATUS_FLAG_DNS_IPV4;\n"
        "            if(dns_status.ipv6_listener_active)record.flags|=SUITE_STATUS_FLAG_DNS_IPV6;\n"
        "            record.dns_queries=dns_status.queries;\n"
        "            record.dns_local_responses=dns_status.local_responses;\n"
        "        }\n"
        "        if(dns_last<0){\n"
        "            record.dns_state=SUITE_STATUS_DNS_COMPROMISED;\n"
        "        }else if(dns_last==0&&dns_status_ok&&\n"
        "                 dns_status.state==SUITE_DNS_VERIFIED&&dns_status.worker_alive&&\n"
        "                 dns_status.ipv4_listener_active){\n"
        "            record.dns_state=SUITE_STATUS_DNS_VERIFIED;\n"
        "        }else{\n"
        "            record.dns_state=SUITE_STATUS_DNS_DEGRADED;\n"
        "            if(dns_status_ok&&dns_status.config_fallback)\n"
        "                record.flags|=SUITE_STATUS_FLAG_DNS_CONFIG_FALLBACK;\n"
        "        }\n"
        "    }\n"
        "    if(firewall_compromised||record.dns_state==SUITE_STATUS_DNS_COMPROMISED){\n"
        "        record.global_state=SUITE_STATUS_COMPROMISED;\n"
        "    }else if(record.firewall_state==(uint8_t)NF_STATE_VERIFIED&&\n"
        "              record.firewall_assurance!=(uint8_t)NF_STATUS_POLICY_NONE){\n"
        "        if(record.dns_state==SUITE_STATUS_DNS_DISABLED||\n"
        "           record.dns_state==SUITE_STATUS_DNS_VERIFIED)\n"
        "            record.global_state=SUITE_STATUS_VERIFIED;\n"
        "        else record.global_state=SUITE_STATUS_DEGRADED_DNS;\n"
        "    }else{\n"
        "        record.global_state=SUITE_STATUS_DEGRADED_FIREWALL;\n"
        "    }\n"
        "    record.monotonic_ms=monotonic_ms();\n"
        "    record.sequence=g_suite_status_sequence++;\n"
        "    int rc=suite_status_ps5_publish(&g_suite_status,&record);\n"
        "    if(rc!=0){\n"
        "        if(suite_status_ps5_remove(&g_suite_status)==0){\n"
        "            nf_log_puts(\"[nanosuite] global-status=PUBLISH_FAILED stale-status-removed\");\n"
        "        }else{\n"
        "            g_suite_status_unsafe=1;\n"
        "            g_running=0;\n"
        "            nf_log_puts(\"[nanosuite] global-status=PUBLISH_FAILED removal=FAILED protection=RETAIN_FAIL_CLOSED\");\n"
        "        }\n"
        "    }\n"
        "    return rc;\n"
        "}\n"
        "\nstatic void suite_firewall_status_projection(\n"
        "    nf_packet_runtime_result result,const nf_packet_runtime *runtime,\n"
        "    nf_status_policy_kind assurance,uint8_t *state,uint8_t *published){\n"
        "    *state=(uint8_t)NF_STATE_DEGRADED;*published=(uint8_t)NF_STATUS_POLICY_NONE;\n"
        "    if(result==NF_PACKET_RUNTIME_RESTORED){*state=(uint8_t)NF_STATE_RESTORED;return;}\n"
        "    if(result!=NF_PACKET_RUNTIME_OK||!runtime||runtime->tx_session.state!=NF_IPFW_TX_VERIFIED)return;\n"
        "    int assurance_verified=\n"
        "        assurance==NF_STATUS_POLICY_ROUTE_ISOLATION_V1||\n"
        "        assurance==NF_STATUS_POLICY_NATIVE_SELECTIVE_V1||\n"
        "        assurance==NF_STATUS_POLICY_PACKET_FILTER_V1;\n"
        "    if(assurance_verified){*state=(uint8_t)NF_STATE_VERIFIED;*published=(uint8_t)assurance;}\n"
        "}\n"
        "\nstatic int suite_publish_global_status(\n"
        "    nf_packet_runtime_result result,const nf_packet_runtime *runtime,\n"
        "    nf_status_policy_kind assurance,int dns_enabled,int dns_last,\n"
        "    suite_dns_bridge *dns){\n"
        "    uint8_t state=(uint8_t)NF_STATE_DEGRADED;\n"
        "    uint8_t published=(uint8_t)NF_STATUS_POLICY_NONE;\n"
        "    suite_firewall_status_projection(result,runtime,assurance,&state,&published);\n"
        "    return suite_publish_global_status_values(\n"
        "        state,published,result==NF_PACKET_RUNTIME_COMPROMISED,\n"
        "        dns_enabled,dns_last,dns);\n"
        "}\n"
    )
    text = replace_once(
        text, signal_marker, signal_insert, "suite SceNet finalizer")

    vars_marker = (
        "    nf_status_policy_kind status_assurance =\n"
        "        qualified ? NF_STATUS_POLICY_PACKET_FILTER_V1 : NF_STATUS_POLICY_NONE;\n"
    )
    vars_insert = vars_marker + (
        "    suite_dns_supervisor suite_dns;\n"
        "    const char *suite_dns_profile=g_suite_config_loaded?"
        "g_suite_config.dns_profile:SUITE_DNS_DEFAULT_PROFILE;\n"
        "    int suite_dns_enabled=g_suite_config_loaded&&g_suite_config.dns_enabled;\n"
        "    suite_dns_supervisor_init(&suite_dns,suite_dns_profile,53u,\n"
        "                              suite_dns_enabled,NULL);\n"
        "    int suite_update_scenet_lease = 0;\n"
        "    int suite_update_scenet_compromised = 0;\n"
        "    /* 1 means enabled but not yet verified; only real runtime faults use <0. */\n"
        "    int suite_dns_last = suite_dns.last_result;\n"
        "    nf_log_printf(\"[nanosuite] build-commit=%s firewall-base=%s "
        "dns-profile=%s dns-enabled=%u dns-admission=%s\\n\",\n"
        "                  NF_SUITE_BUILD_SHA,NF_BUILD_SHA,suite_dns_profile,\n"
        "                  (unsigned)suite_dns_enabled,\n"
        "                  suite_dns_enabled?\"LISTENER_CAPABILITY\":\"DISABLED\");\n"
        "    suite_global_status_begin(\n"
        "        app->status.boot_sec,app->status.boot_usec,app->status.heartbeat_ms);\n"
    )
    text = replace_once(text, vars_marker, vars_insert, "suite runtime variables")

    start_marker = (
        "    (void)publish_packet_status(app, result, &runtime, "
        "sequence++,status_assurance);\n"
    )
    start_block = (
        "    if(g_running&&result==NF_PACKET_RUNTIME_OK&&suite_dns_enabled){\n"
        "        int dns_rc=suite_dns_supervisor_start(&suite_dns);\n"
        "        suite_dns_last=dns_rc;\n"
        "        if(dns_rc==0){\n"
        "            suite_dns_status dns_status={0};\n"
        "            if(suite_dns_supervisor_status(&suite_dns,&dns_status)==0)\n"
        "                nf_log_printf(\"[nanosuite] dns=VERIFIED "
        "ipv4-port=%u ipv6=%u mandatory=%zu dynamic=%zu "
        "deduplicated=%zu worker=%u scenet-lease=%u\\n\",\n"
        "                    (unsigned)dns_status.bound_port4,"
        "(unsigned)dns_status.ipv6_listener_active,\n"
        "                    dns_status.mandatory_rule_count,"
        "dns_status.dynamic_rule_count,\n"
        "                    dns_status.mandatory_duplicates_skipped,"
        "(unsigned)dns_status.worker_alive,\n"
        "                    (unsigned)suite_dns.lease_active);\n"
        "        }else if(suite_dns.compromised){\n"
        "            nf_log_printf(\"[nanosuite] dns=COMPROMISED reason=SCENET_LEASE_%s firewall=RETAIN_FAIL_CLOSED retry=DISABLED\\n\",\n"
        "                          suite_scenet_result_name(suite_dns.last_lease_result));\n"
        "            result=NF_PACKET_RUNTIME_COMPROMISED;\n"
        "            g_running=0;\n"
        "        }else if(dns_rc<0){\n"
        "            nf_log_puts(\"[nanosuite] dns=COMPROMISED reason=DNS_COMPONENT firewall=RETAINED retry=DISABLED\");\n"
        "        }else{\n"
        "            suite_dns_status dns_status={0};\n"
        "            if(suite_dns_supervisor_status(&suite_dns,&dns_status)==0&&dns_status.config_fallback)\n"
        "                nf_log_printf(\"[nanosuite] dns=DEGRADED reason=PROFILE_FALLBACK mandatory=%zu dynamic=%zu worker=%u firewall=RETAINED retry=ENABLED\\n\",\n"
        "                              dns_status.mandatory_rule_count,dns_status.dynamic_rule_count,\n"
        "                              (unsigned)dns_status.worker_alive);\n"
        "            else\n"
        "                nf_log_puts(\"[nanosuite] dns=DEGRADED reason=DNS_START_NOT_VERIFIED firewall=RETAINED retry=ENABLED\");\n"
        "        }\n"
        "    }else if(g_running&&result==NF_PACKET_RUNTIME_OK&&!suite_dns_enabled){\n"
        "        nf_log_puts(\"[nanosuite] dns=DISABLED_CONFIG firewall=VERIFIED\");\n"
        "    }\n\n"
        + start_marker
        + "    (void)suite_publish_global_status(result,&runtime,status_assurance,\n"
          "                                     suite_dns_enabled,suite_dns_last,&suite_dns.bridge);\n"
    )
    text = replace_once(text, start_marker, start_block, "DNS startup injection")

    dump_start_old = (
        "    int sce_dump_active=0;\n"
        "    if(g_running&&result==NF_PACKET_RUNTIME_OK&&\n"
        "       policy->runtime.mode==NF_MODE_ALLOW_INTERNET_EXCEPT&&!selective_route_active)\n"
        "        sce_dump_active=nf_sce_net_dump_start()==0;\n"
    )
    dump_start_new = (
        "    int sce_dump_active=0;\n"
        "    if(g_running&&result==NF_PACKET_RUNTIME_OK&&\n"
        "       policy->runtime.mode==NF_MODE_ALLOW_INTERNET_EXCEPT&&!selective_route_active){\n"
        "        sce_dump_active=nf_sce_net_dump_start()==0;\n"
        "        if(!sce_dump_active&&nf_sce_net_dump_shared_scenet_compromised()){\n"
        "            nf_log_puts(\"[nanosuite] SCE_NET_DUMP_PROBE owner=COMPROMISED; packet runtime retained fail-closed\");\n"
        "            result=NF_PACKET_RUNTIME_COMPROMISED;\n"
        "        }\n"
        "    }\n"
    )
    text = replace_once(
        text, dump_start_old, dump_start_new,
        "dump observer shared-owner startup gate",
    )

    dump_stop_old = (
        "    if(sce_dump_active){\n"
        "        nf_sce_net_dump_poll(&backend.table);\n"
        "        nf_sce_net_dump_stop();\n"
        "        sce_dump_active=0;\n"
        "    }\n"
    )
    dump_stop_new = (
        "    if(sce_dump_active){\n"
        "        nf_sce_net_dump_poll(&backend.table);\n"
        "        nf_sce_net_dump_stop();\n"
        "        sce_dump_active=0;\n"
        "    }\n"
        "    if(nf_sce_net_dump_shared_scenet_compromised()){\n"
        "        nf_log_puts(\"[nanosuite] SCE_NET_DUMP_PROBE shutdown-owner=COMPROMISED; firewall restore forbidden\");\n"
        "        result=NF_PACKET_RUNTIME_COMPROMISED;\n"
        "    }\n"
    )
    text = replace_once(
        text, dump_stop_old, dump_stop_new,
        "dump observer shared-owner shutdown gate",
    )

    text = replace_once(
        text,
        "        int route_cleanup_ok=1;\n",
        "        int route_cleanup_ok=!nf_sce_net_dump_shared_scenet_compromised();\n"
        "        if(!route_cleanup_ok)\n"
        "            nf_log_puts(\"[nanosuite] shutdown: dump SceNet ownership compromised; route/IPFW restoration retained\");\n",
        "stalled updater dump ownership gate",
    )

    update_start_old = (
        "    /* Exactly one startup attempt, only after the local plan is active and verified. */\n"
        "    if(g_running&&result==NF_PACKET_RUNTIME_OK&&policy->domain_database_loaded&&nf_db_mode_supported(policy->runtime.mode)) {\n"
        "        if(nf_https_ready(&update.https)&&pthread_create(&update.thread,NULL,update_worker,&update)==0) {\n"
        "            update.running=1;\n"
        "            puts(\"[nanofirewall] github-update=startup-check-once\");\n"
        "        } else puts(\"[nanofirewall] github-update=unavailable-local-retained\");\n"
        "    }\n"
    )
    update_start_new = (
        "    /* Exactly one startup attempt, only after the local plan is active and verified. */\n"
        "    if(g_running&&result==NF_PACKET_RUNTIME_OK&&policy->domain_database_loaded&&nf_db_mode_supported(policy->runtime.mode)) {\n"
        "        suite_scenet_result update_lease_rc=SUITE_SCENET_UNAVAILABLE;\n"
        "        suite_dns_status updater_dns_status={0};\n"
        "        int updater_dns_ready=!suite_dns_enabled;\n"
        "        if(suite_dns_enabled){\n"
        "            updater_dns_ready=suite_dns_last>=0&&\n"
        "                suite_dns_supervisor_status(&suite_dns,&updater_dns_status)==0&&\n"
        "                updater_dns_status.worker_alive&&updater_dns_status.ipv4_listener_active;\n"
        "            if(!updater_dns_ready)\n"
        "                nf_log_puts(\"[nanosuite] github-update=SKIPPED reason=INTEGRATED_DNS_LISTENER_UNAVAILABLE firewall=UNCHANGED\");\n"
        "        }\n"
        "        if(updater_dns_ready&&nf_https_ready(&update.https)){\n"
        "            update_lease_rc=suite_scenet_ps5_client_acquire(SUITE_SCENET_CLIENT_FIREWALL_UPDATE);\n"
        "            if(update_lease_rc==SUITE_SCENET_OK){\n"
        "                suite_update_scenet_lease=1;\n"
        "                if(pthread_create(&update.thread,NULL,update_worker,&update)==0){\n"
        "                    update.running=1;\n"
        "                    puts(\"[nanofirewall] github-update=startup-check-once\");\n"
        "                    nf_log_puts(\"[nanosuite] updater-scenet-lease=ACQUIRED\");\n"
        "                }else{\n"
        "                    suite_scenet_result release_rc=suite_scenet_ps5_client_release(SUITE_SCENET_CLIENT_FIREWALL_UPDATE);\n"
        "                    if(release_rc==SUITE_SCENET_OK)suite_update_scenet_lease=0;\n"
        "                    else{\n"
        "                        suite_update_scenet_compromised=1;\n"
        "                        result=NF_PACKET_RUNTIME_COMPROMISED;\n"
        "                        nf_log_printf(\"[nanosuite] updater-scenet-lease=RELEASE_FAILED phase=CREATE_FAILED result=%s ownership=RETAINED\\n\",\n"
        "                                      suite_scenet_result_name(release_rc));\n"
        "                    }\n"
        "                    puts(\"[nanofirewall] github-update=unavailable-local-retained\");\n"
        "                }\n"
        "            }else{\n"
        "                nf_log_printf(\"[nanosuite] updater-scenet-lease=REFUSED result=%s owner=COMPROMISED; update skipped\\n\",\n"
        "                              suite_scenet_result_name(update_lease_rc));\n"
        "                result=NF_PACKET_RUNTIME_COMPROMISED;\n"
        "                puts(\"[nanofirewall] github-update=unavailable-local-retained\");\n"
        "            }\n"
        "        }else puts(\"[nanofirewall] github-update=unavailable-local-retained\");\n"
        "    }\n"
    )
    text = replace_once(
        text, update_start_old, update_start_new,
        "Firewall updater shared SceNet lease",
    )

    update_done_old = (
        "                pthread_join(update.thread,NULL);update.running=0;\n"
    )
    update_done_new = (
        "                pthread_join(update.thread,NULL);update.running=0;\n"
        "                if(suite_update_scenet_lease){\n"
        "                    suite_scenet_result update_release=suite_scenet_ps5_client_release(SUITE_SCENET_CLIENT_FIREWALL_UPDATE);\n"
        "                    if(update_release==SUITE_SCENET_OK){\n"
        "                        suite_update_scenet_lease=0;\n"
        "                        nf_log_puts(\"[nanosuite] updater-scenet-lease=RELEASED phase=RUNTIME_DONE\");\n"
        "                    }else{\n"
        "                        suite_update_scenet_compromised=1;\n"
        "                        nf_log_printf(\"[nanosuite] updater-scenet-lease=RELEASE_FAILED phase=RUNTIME_DONE result=%s ownership=RETAINED\\n\",\n"
        "                                      suite_scenet_result_name(update_release));\n"
        "                        result=NF_PACKET_RUNTIME_COMPROMISED;\n"
        "                    }\n"
        "                }\n"
    )
    text = replace_once(
        text, update_done_old, update_done_new,
        "Firewall updater runtime-complete lease release",
    )

    worker_stall_old = (
        "    if(update.running&&!wait_worker_done(&update.done)) {\n"
        "        puts(\"[nanofirewall] shutdown: worker deadline exceeded\");\n"
    )
    worker_stall_new = (
        "    if(update.running&&!wait_worker_done(&update.done)) {\n"
        "        puts(\"[nanofirewall] shutdown: worker deadline exceeded\");\n"
        "        if(suite_global_status_remove_checked(\"WORKER_STALLED_PRE_RESTORE\")!=0){\n"
        "            nf_ps5_status_remove(&app->status);\n"
        "            nf_reject_log_close();\n"
        "            nf_log_close();\n"
        "            _exit(NF_EXIT_SUITE_STATUS_UNSAFE);\n"
        "        }\n"
    )
    text = replace_once(
        text, worker_stall_old, worker_stall_new,
        "worker-stalled public status pre-restore gate",
    )

    update_shutdown_old = (
        "    if(update.running)pthread_join(update.thread,NULL);\n"
        "    free(update.bytes);\n"
        "    puts(\"[nanofirewall] shutdown: update worker drained\");\n"
    )
    update_shutdown_new = (
        "    if(update.running)pthread_join(update.thread,NULL);\n"
        "    if(suite_update_scenet_lease&&!suite_update_scenet_compromised){\n"
        "        suite_scenet_result update_release=suite_scenet_ps5_client_release(SUITE_SCENET_CLIENT_FIREWALL_UPDATE);\n"
        "        if(update_release==SUITE_SCENET_OK){\n"
        "            suite_update_scenet_lease=0;\n"
        "            nf_log_puts(\"[nanosuite] updater-scenet-lease=RELEASED phase=SHUTDOWN\");\n"
        "        }else{\n"
        "            suite_update_scenet_compromised=1;\n"
        "            nf_log_printf(\"[nanosuite] updater-scenet-lease=RELEASE_FAILED phase=SHUTDOWN result=%s ownership=RETAINED; firewall retained\\n\",\n"
        "                          suite_scenet_result_name(update_release));\n"
        "            result=NF_PACKET_RUNTIME_COMPROMISED;\n"
        "        }\n"
        "    }else if(suite_update_scenet_lease&&suite_update_scenet_compromised){\n"
        "        nf_log_puts(\"[nanosuite] updater-scenet-lease=RETAINED reason=PRIOR_AMBIGUOUS_RELEASE no-retry=1; firewall retained\");\n"
        "        result=NF_PACKET_RUNTIME_COMPROMISED;\n"
        "    }\n"
        "    free(update.bytes);\n"
        "    puts(\"[nanofirewall] shutdown: update worker drained\");\n"
        "    {\n"
        "        int dns_stop=suite_dns_supervisor_stop(&suite_dns);\n"
        "        if(dns_stop!=0){\n"
        "            nf_log_printf(\"[nanosuite] shutdown: DNS teardown=%s lease=%s; firewall and shared SceNet intentionally retained\\n\",\n"
        "                          suite_dns_stop_failure_name(suite_dns.stop_failure),\n"
        "                          suite_scenet_result_name(suite_dns.last_lease_result));\n"
        "            (void)suite_global_status_remove_checked(\"DNS_TEARDOWN_FAILED_EXIT\");\n"
        "            nf_ps5_status_remove(&app->status);\n"
        "            nf_reject_log_close();\n"
        "            nf_log_close();\n"
        "            _exit(NF_EXIT_SUITE_DNS_STALLED);\n"
        "        }\n"
        "        if(suite_global_status_remove_checked(\"PACKET_PRE_FIREWALL_RESTORE\")!=0){\n"
        "            nf_ps5_status_remove(&app->status);\n"
        "            nf_reject_log_close();\n"
        "            nf_log_close();\n"
        "            _exit(NF_EXIT_SUITE_STATUS_UNSAFE);\n"
        "        }\n"
        "        nf_log_puts(\"[nanosuite] shutdown: updater drained, DNS worker drained, suite status removal proven and DNS SceNet lease released before firewall teardown\");\n"
        "    }\n"
    )
    text = replace_once(
        text, update_shutdown_old, update_shutdown_new,
        "Firewall updater shutdown lease release",
    )

    loop_marker = (
        "    while (g_running) {\n"
        "        sleep_ms(policy->runtime.reconcile_ms);\n"
        "        if (!g_running)\n"
        "            break;\n\n"
        "        if (result==NF_PACKET_RUNTIME_OK) {\n"
    )
    loop_block = (
        "    uint64_t suite_next_legacy_probe=monotonic_ms()+1000u;\n"
        "    while (g_running) {\n"
        "        sleep_ms(policy->runtime.reconcile_ms);\n"
        "        if (!g_running)\n"
        "            break;\n\n"
        "        if(monotonic_ms()>=suite_next_legacy_probe){\n"
        "            const char *legacy_path=NULL;\n"
        "            suite_legacy_guard_result legacy=suite_legacy_residents_probe(&legacy_path);\n"
        "            suite_next_legacy_probe=monotonic_ms()+1000u;\n"
        "            if(legacy!=SUITE_LEGACY_CLEAR){\n"
        "                nf_log_printf(\"[nanosuite] runtime-conflict legacy-resident=%s state=%s firewall=RETAIN_FAIL_CLOSED\\n\",\n"
        "                              legacy_path?legacy_path:\"?\",\n"
        "                              suite_legacy_guard_result_name(legacy));\n"
        "                result=NF_PACKET_RUNTIME_COMPROMISED;\n"
        "                (void)publish_packet_status(app,result,&runtime,sequence++,status_assurance);\n"
        "                (void)suite_publish_global_status(result,&runtime,status_assurance,\n"
        "                                                 suite_dns_enabled,suite_dns_last,&suite_dns.bridge);\n"
        "                break;\n"
        "            }\n"
        "        }\n\n"
        "        if(result==NF_PACKET_RUNTIME_OK&&suite_dns_enabled){\n"
        "            int dns_rc=suite_dns_supervisor_tick(&suite_dns);\n"
        "            if(dns_rc<0&&suite_dns.compromised){\n"
        "                nf_log_printf(\"[nanosuite] dns-runtime=COMPROMISED reason=SCENET_OWNERSHIP_%s firewall=RETAIN_FAIL_CLOSED\\n\",\n"
        "                              suite_scenet_result_name(suite_dns.last_lease_result));\n"
        "                result=NF_PACKET_RUNTIME_COMPROMISED;\n"
        "            }\n"
        "            if(dns_rc!=suite_dns_last){\n"
        "                nf_log_printf(\"[nanosuite] dns-runtime=%s "
        "firewall=UNCHANGED\\n\",\n"
        "                              dns_rc==0?\"VERIFIED\":"
        "dns_rc>0?\"DEGRADED_RETRYING\":\"COMPROMISED\");\n"
        "                suite_dns_last=dns_rc;\n"
        "                (void)suite_publish_global_status(result,&runtime,status_assurance,\n"
        "                                                 suite_dns_enabled,suite_dns_last,&suite_dns.bridge);\n"
        "            }\n"
        "        }\n\n"
        "        if (result==NF_PACKET_RUNTIME_OK) {\n"
    )
    text = replace_once(text, loop_marker, loop_block, "DNS tick injection")

    status_loop_marker = (
        "        if(result!=NF_PACKET_RUNTIME_OK||monotonic_ms()>=next_status) {\n"
        "            (void)publish_packet_status(app,result,&runtime,sequence++,status_assurance);\n"
        "            next_status=monotonic_ms()+app->status.heartbeat_ms;\n"
        "        }\n"
    )
    status_loop_insert = (
        "        if(result!=NF_PACKET_RUNTIME_OK||monotonic_ms()>=next_status) {\n"
        "            (void)publish_packet_status(app,result,&runtime,sequence++,status_assurance);\n"
        "            (void)suite_publish_global_status(result,&runtime,status_assurance,\n"
        "                                             suite_dns_enabled,suite_dns_last,&suite_dns.bridge);\n"
        "            next_status=monotonic_ms()+app->status.heartbeat_ms;\n"
        "        }\n"
    )
    text = replace_once(
        text, status_loop_marker, status_loop_insert,
        "global suite status heartbeat",
    )

    route_start_marker = (
        "    nf_runtime_result result = nf_runtime_start(&runtime);\n"
        "    if (result == NF_RUNTIME_UNQUALIFIED) {\n"
        "        if (sony_open)\n"
        "            (void)nf_sony_adapter_close(&sony);\n"
        "        return 8;\n"
        "    }\n\n"
        "    while (g_running) {\n"
    )
    route_start_block = (
        "    nf_runtime_result result = nf_runtime_start(&runtime);\n"
        "    if (result == NF_RUNTIME_UNQUALIFIED) {\n"
        "        if (sony_open)\n"
        "            (void)nf_sony_adapter_close(&sony);\n"
        "        return 8;\n"
        "    }\n\n"
        "    suite_dns_supervisor route_dns;\n"
        "    const char *route_dns_profile=g_suite_config_loaded?\n"
        "        g_suite_config.dns_profile:SUITE_DNS_DEFAULT_PROFILE;\n"
        "    int route_dns_enabled=g_suite_config_loaded&&g_suite_config.dns_enabled;\n"
        "    suite_dns_supervisor_init(&route_dns,route_dns_profile,53u,\n"
        "                              route_dns_enabled,NULL);\n"
        "    int route_dns_last=route_dns.last_result;\n"
        "    suite_global_status_begin(\n"
        "        app->status.boot_sec,app->status.boot_usec,app->status.heartbeat_ms);\n"
        "    if(g_running&&result==NF_RUNTIME_OK&&\n"
        "       runtime.session.state==NF_STATE_VERIFIED&&route_dns_enabled){\n"
        "        route_dns_last=suite_dns_supervisor_start(&route_dns);\n"
        "        nf_log_printf(\"[nanosuite] route-fallback dns-start=%s lease=%s admission=LISTENER_CAPABILITY firewall=ROUTE_ISOLATION_V1\\n\",\n"
        "                      route_dns_last==0?\"VERIFIED\":\n"
        "                      route_dns_last>0?\"DEGRADED\":\"COMPROMISED\",\n"
        "                      route_dns.lease_active?\"ACTIVE\":\n"
        "                      suite_scenet_result_name(route_dns.last_lease_result));\n"
        "        if(route_dns_last<0&&route_dns.compromised){\n"
        "            result=NF_RUNTIME_COMPROMISED;\n"
        "            runtime.session.state=NF_STATE_DEGRADED;\n"
        "            g_running=0;\n"
        "            nf_log_printf(\"[nanosuite] route-fallback dns=COMPROMISED reason=SCENET_OWNERSHIP_%s route-firewall=RETAIN_FAIL_CLOSED\\n\",\n"
        "                          suite_scenet_result_name(route_dns.last_lease_result));\n"
        "        }\n"
        "    }\n"
        "    (void)suite_publish_global_status_values(\n"
        "        (uint8_t)runtime.session.state,\n"
        "        (uint8_t)((result==NF_RUNTIME_OK&&runtime.session.state==NF_STATE_VERIFIED)?\n"
        "                  NF_STATUS_POLICY_ROUTE_ISOLATION_V1:NF_STATUS_POLICY_NONE),\n"
        "        result==NF_RUNTIME_COMPROMISED||runtime.session.recovery_compromised,\n"
        "        route_dns_enabled,route_dns_last,&route_dns.bridge);\n"
        "    uint64_t route_next_suite_status=monotonic_ms()+app->status.heartbeat_ms;\n"
        "    uint64_t route_next_legacy_probe=monotonic_ms()+1000u;\n"
        "    int route_legacy_conflict=0;\n\n"
        "    while (g_running) {\n"
    )
    text = replace_once(
        text, route_start_marker, route_start_block,
        "route fallback DNS startup",
    )

    route_tick_marker = (
        "        result = nf_runtime_tick(&runtime);\n"
        "        if (policy->runtime.mode == NF_MODE_OBSERVE &&\n"
    )
    route_tick_block = (
        "        if(monotonic_ms()>=route_next_legacy_probe){\n"
        "            const char *legacy_path=NULL;\n"
        "            suite_legacy_guard_result legacy=suite_legacy_residents_probe(&legacy_path);\n"
        "            route_next_legacy_probe=monotonic_ms()+1000u;\n"
        "            if(legacy!=SUITE_LEGACY_CLEAR){\n"
        "                route_legacy_conflict=1;\n"
        "                result=NF_RUNTIME_COMPROMISED;\n"
        "                runtime.session.state=NF_STATE_DEGRADED;\n"
        "                nf_log_printf(\"[nanosuite] route-fallback runtime-conflict legacy-resident=%s state=%s route-firewall=RETAIN_FAIL_CLOSED\\n\",\n"
        "                              legacy_path?legacy_path:\"?\",\n"
        "                              suite_legacy_guard_result_name(legacy));\n"
        "                (void)suite_publish_global_status_values(\n"
        "                    (uint8_t)runtime.session.state,\n"
        "                    (uint8_t)NF_STATUS_POLICY_NONE,1,\n"
        "                    route_dns_enabled,route_dns_last,&route_dns.bridge);\n"
        "                break;\n"
        "            }\n"
        "        }\n"
        "        result = nf_runtime_tick(&runtime);\n"
        "        if(result==NF_RUNTIME_OK&&runtime.session.state==NF_STATE_VERIFIED&&\n"
        "           route_dns_enabled){\n"
        "            int dns_rc=suite_dns_supervisor_tick(&route_dns);\n"
        "            if(dns_rc<0&&route_dns.compromised){\n"
        "                result=NF_RUNTIME_COMPROMISED;\n"
        "                runtime.session.state=NF_STATE_DEGRADED;\n"
        "                route_dns_last=dns_rc;\n"
        "                nf_log_printf(\"[nanosuite] route-fallback dns-runtime=COMPROMISED reason=SCENET_OWNERSHIP_%s route-firewall=RETAIN_FAIL_CLOSED\\n\",\n"
        "                              suite_scenet_result_name(route_dns.last_lease_result));\n"
        "                (void)suite_publish_global_status_values(\n"
        "                    (uint8_t)runtime.session.state,(uint8_t)NF_STATUS_POLICY_NONE,1,\n"
        "                    route_dns_enabled,route_dns_last,&route_dns.bridge);\n"
        "                break;\n"
        "            }\n"
        "            if(dns_rc!=route_dns_last){\n"
        "                nf_log_printf(\"[nanosuite] route-fallback dns-runtime=%s firewall=UNCHANGED\\n\",\n"
        "                              dns_rc==0?\"VERIFIED\":\n"
        "                              dns_rc>0?\"DEGRADED_RETRYING\":\"COMPROMISED\");\n"
        "                route_dns_last=dns_rc;\n"
        "            }\n"
        "        }\n"
        "        if(result!=NF_RUNTIME_OK||monotonic_ms()>=route_next_suite_status){\n"
        "            (void)suite_publish_global_status_values(\n"
        "                (uint8_t)runtime.session.state,\n"
        "                (uint8_t)((result==NF_RUNTIME_OK&&runtime.session.state==NF_STATE_VERIFIED)?\n"
        "                          NF_STATUS_POLICY_ROUTE_ISOLATION_V1:NF_STATUS_POLICY_NONE),\n"
        "                result==NF_RUNTIME_COMPROMISED||runtime.session.recovery_compromised,\n"
        "                route_dns_enabled,route_dns_last,&route_dns.bridge);\n"
        "            route_next_suite_status=monotonic_ms()+app->status.heartbeat_ms;\n"
        "        }\n"
        "        if (policy->runtime.mode == NF_MODE_OBSERVE &&\n"
    )
    text = replace_once(
        text, route_tick_marker, route_tick_block,
        "route fallback DNS tick and global status",
    )

    route_stop_marker = (
        "    if(route_legacy_conflict){\n"
        "        nf_log_puts(\"[nanosuite] route-fallback legacy conflict: retaining route isolation and Sony SceNet lease; reboot/network reset required\");\n"
        "        return 16;\n"
        "    }\n"
        "    int exit_code = 0;\n"
        "    if (policy->runtime.mode == NF_MODE_NO_INTERNET &&\n"
    )
    route_stop_block = (
        "    {\n"
        "        int route_dns_stop=suite_dns_supervisor_stop(&route_dns);\n"
        "        if(route_dns_stop!=0){\n"
        "            nf_log_printf(\"[nanosuite] route-fallback shutdown: DNS teardown=%s lease=%s; route firewall retained\\n\",\n"
        "                          suite_dns_stop_failure_name(route_dns.stop_failure),\n"
        "                          suite_scenet_result_name(route_dns.last_lease_result));\n"
        "            (void)suite_global_status_remove_checked(\"ROUTE_DNS_TEARDOWN_FAILED_EXIT\");\n"
        "            return NF_EXIT_SUITE_DNS_STALLED;\n"
        "        }\n"
        "        if(suite_global_status_remove_checked(\"ROUTE_PRE_RESTORE\")!=0)\n"
        "            return NF_EXIT_SUITE_STATUS_UNSAFE;\n"
        "        nf_log_puts(\"[nanosuite] route-fallback shutdown: DNS drained and public status removal proven before route restore\");\n"
        "    }\n"
        "    if(route_legacy_conflict){\n"
        "        nf_log_puts(\"[nanosuite] route-fallback legacy conflict: retaining route isolation and Sony SceNet lease; reboot/network reset required\");\n"
        "        return 16;\n"
        "    }\n"
        "    int exit_code = 0;\n"
        "    if (policy->runtime.mode == NF_MODE_NO_INTERNET &&\n"
    )
    text = replace_once(
        text, route_stop_marker, route_stop_block,
        "route fallback DNS teardown",
    )

    route_restore_failure_old = (
        "        if (restored != NF_RUNTIME_STOPPED) {\n"
        "            puts(\"[nanofirewall] route-restore=failed-or-compromised\");\n"
        "            exit_code = 9;\n"
        "        } else {\n"
        "            puts(\"[nanofirewall] route-restore=complete\");\n"
        "        }\n"
    )
    route_restore_failure_new = (
        "        if(restored==NF_RUNTIME_STATUS_FAILED&&\n"
        "           runtime.session.state==NF_STATE_RESTORED&&\n"
        "           !runtime.session.has_ipv4_restore&&!runtime.session.has_ipv6_restore&&\n"
        "           !runtime.session.recovery_compromised){\n"
        "            nf_log_puts(\"[nanosuite] route-restore=COMPLETE status-publication=FAILED; Sony close remains safe\");\n"
        "            exit_code=9;\n"
        "        }else if (restored != NF_RUNTIME_STOPPED) {\n"
        "            nf_log_puts(\"[nanosuite] route-restore=failed-or-compromised; retaining Sony SceNet lease and native recovery context\");\n"
        "            return 9;\n"
        "        } else {\n"
        "            puts(\"[nanofirewall] route-restore=complete\");\n"
        "        }\n"
    )
    text = replace_once(
        text, route_restore_failure_old, route_restore_failure_new,
        "route restore failure retains Sony ownership",
    )

    text = replace_once(
        text,
        'syscall(SYS_thr_set_name,-1,"nanofirewall")',
        'syscall(SYS_thr_set_name,-1,"nanosuite")',
        "process thread label",
    )
    legacy_guard_marker = (
        "    if (nf_ps5_lock_acquire(NF_PS5_LOCK_PATH, &lock_fd) != 0) {\n"
        "        puts(\"[nanofirewall] singleton=already-running-or-lock-failed\");\n"
        "        return 3;\n"
        "    }\n"
        "    if (nf_log_open(NF_PS5_RUNTIME_DIR \"/nanofirewall.log\",\n"
    )
    legacy_guard_block = (
        "    if (nf_ps5_lock_acquire(NF_PS5_LOCK_PATH, &lock_fd) != 0) {\n"
        "        puts(\"[nanofirewall] singleton=already-running-or-lock-failed\");\n"
        "        return 3;\n"
        "    }\n"
        "    {\n"
        "        const char *legacy_path=NULL;\n"
        "        suite_legacy_guard_result legacy=suite_legacy_residents_probe(&legacy_path);\n"
        "        if(legacy!=SUITE_LEGACY_CLEAR){\n"
        "            printf(\"[nanosuite] startup-refused legacy-resident=%s state=%s exit=%d; no config/log/network side effects\\n\",\n"
        "                   legacy_path?legacy_path:\"?\",\n"
        "                   suite_legacy_guard_result_name(legacy),\n"
        "                   NF_EXIT_SUITE_LEGACY_CONFLICT);\n"
        "            nf_ps5_lock_release(&lock_fd);\n"
        "            return NF_EXIT_SUITE_LEGACY_CONFLICT;\n"
        "        }\n"
        "    }\n"
        "    if (nf_log_open(NF_PS5_RUNTIME_DIR \"/nanofirewall.log\",\n"
    )
    text = replace_once(
        text, legacy_guard_marker, legacy_guard_block,
        "legacy standalone resident admission guard",
    )

    config_load_marker = (
        "    if (nf_ps5_load_policy(NF_PS5_CONFIG_PATH, &policy) != 0) {\n"
        "        puts(\"[nanofirewall] ERROR stage=startup result=CONFIGURATION_REJECTED backend=not-started filter=NOT_ACTIVE exit=2\");\n"
        "        nf_firewall_policy_free(&policy);\n"
        "        nf_log_close();\n"
        "        nf_ps5_lock_release(&lock_fd);\n"
        "        return 2;\n"
        "    }\n"
    )
    config_load_insert = (
        "    suite_config_result suite_cfg_rc=\n"
        "        suite_config_load_file(SUITE_CONFIG_PATH,&g_suite_config);\n"
        "    if(suite_cfg_rc!=SUITE_CONFIG_OK){\n"
        "        nf_log_printf(\"[nanosuite] ERROR global-config=%s path=%s exit=2\\n\",\n"
        "                      suite_config_result_name(suite_cfg_rc),SUITE_CONFIG_PATH);\n"
        "        nf_ps5_lock_release(&lock_fd);\n"
        "        nf_log_close();\n"
        "        return 2;\n"
        "    }\n"
        "    suite_cfg_rc=suite_config_write_firewall_projection(\n"
        "        &g_suite_config,NF_PS5_RUNTIME_DIR,\"nanofirewall.ini\");\n"
        "    if(suite_cfg_rc!=SUITE_CONFIG_OK){\n"
        "        nf_log_printf(\"[nanosuite] ERROR firewall-projection=%s exit=2\\n\",\n"
        "                      suite_config_result_name(suite_cfg_rc));\n"
        "        nf_ps5_lock_release(&lock_fd);\n"
        "        nf_log_close();\n"
        "        return 2;\n"
        "    }\n"
        "    g_suite_config_loaded=1;\n"
        "    nf_log_printf(\"[nanosuite] global-config=OK firewall-mode=%s "
        "reconcile-ms=%u dns-enabled=%u dns-profile=%s\\n\",\n"
        "                  g_suite_config.firewall_mode,\n"
        "                  (unsigned)g_suite_config.reconcile_ms,\n"
        "                  (unsigned)g_suite_config.dns_enabled,\n"
        "                  g_suite_config.dns_profile);\n\n"
        + config_load_marker
    )
    text = replace_once(
        text, config_load_marker, config_load_insert,
        "global suite config load and Firewall projection",
    )

    text = replace_once(
        text,
        "    if(nf_log_prune_traffic(NF_PS5_RUNTIME_DIR \"/network-rejected.log\",NF_PS5_RUNTIME_DIR \"/network-rejected.prev.log\")!=0)\n        puts(\"[nanofirewall] traffic-log-prune=failed\");\n",
        "    if(suite_global_status_preflight_clear(app.status.boot_sec,app.status.boot_usec)!=0){\n"
        "        nf_log_printf(\"[nanosuite] ERROR global-status-preflight=FAILED exit=%d network-mutation=NONE\\n\",\n"
        "                      NF_EXIT_SUITE_STATUS_UNSAFE);\n"
        "        nf_ps5_status_remove(&app.status);\n"
        "        nf_log_close();\n"
        "        nf_ps5_lock_release(&lock_fd);\n"
        "        nf_firewall_policy_free(&policy);\n"
        "        return NF_EXIT_SUITE_STATUS_UNSAFE;\n"
        "    }\n"
        "    nf_log_puts(\"[nanosuite] global-status-preflight=CLEAR network-mutation=NONE\");\n"
        "    uint64_t suite_observed_authid=0;\n"
        "    suite_authid_observation suite_authid=SUITE_AUTHID_UNPROVEN;\n"
        "    if(g_suite_config_loaded&&g_suite_config.dns_enabled)\n"
        "        suite_authid=suite_ps5_inspect_authid(&suite_observed_authid);\n"
        "    nf_log_printf(\"[nanosuite] dns-authid=%s observed=0x%016llx mutation=NONE admission=LISTENER_CAPABILITY\\n\",\n"
        "                  !g_suite_config.dns_enabled?\"NOT_REQUIRED_DISABLED\":\n"
        "                  suite_authid_observation_name(suite_authid),\n"
        "                  (unsigned long long)suite_observed_authid);\n"
        "    if(policy.runtime.mode!=NF_MODE_OBSERVE){\n        suite_scenet_result net_rc=suite_scenet_ps5_open();\n        if(net_rc!=SUITE_SCENET_OK){\n            nf_log_printf(\"[nanosuite] ERROR shared-scenet=open-failed result=%s exit=20\\n\",\n                          suite_scenet_result_name(net_rc));\n            nf_ps5_status_remove(&app.status);\n            nf_log_close();\n            if(net_rc==SUITE_SCENET_TERM_FAILED)\n                _exit(20); /* singleton lock retained until process death */\n            nf_ps5_lock_release(&lock_fd);\n            nf_firewall_policy_free(&policy);\n            return 20;\n        }\n        g_suite_scenet_opened=1;\n        int init_raw=0;\n        int init_raw_rc=suite_scenet_ps5_init_raw(&init_raw);\n        if(g_suite_config_loaded&&g_suite_config.dns_enabled){\n            suite_scenet_result term_req=suite_scenet_ps5_require_term_raw(0);\n            if(init_raw_rc!=0||init_raw!=0||term_req!=SUITE_SCENET_OK){\n                nf_log_printf(\"[nanosuite] ERROR dns-scenet-abi=UNQUALIFIED init-query=%d init-raw=0x%08x expected-init=0 term-require=%s expected-term=0 exit=20\\n\",\n                              init_raw_rc,(unsigned)init_raw,suite_scenet_result_name(term_req));\n                int abi_close=suite_scenet_finalize(\"DNS_SCENET_ABI_REJECT\");\n                nf_ps5_status_remove(&app.status);\n                nf_log_close();\n                if(abi_close!=0)\n                    _exit(20); /* singleton lock retained on ambiguous Term */\n                nf_ps5_lock_release(&lock_fd);\n                nf_firewall_policy_free(&policy);\n                return 20;\n            }\n        }\n        nf_log_printf(\"[nanosuite] shared-scenet=READY init-raw=0x%08x owner=SUITE dns-abi=%s\\n\",\n                      (unsigned)init_raw,\n                      g_suite_config.dns_enabled?\"INIT0_TERM0\":\"NOT_REQUIRED_DISABLED\");\n    }\n\n    if(nf_log_prune_traffic(NF_PS5_RUNTIME_DIR \"/network-rejected.log\",NF_PS5_RUNTIME_DIR \"/network-rejected.prev.log\")!=0)\n        puts(\"[nanofirewall] traffic-log-prune=failed\");\n",
        "shared SceNet startup",
    )

    text = replace_once(
        text,
        "    nf_ps5_status_remove(&app.status);\n    nf_reject_log_close();\n",
        "    if(suite_global_status_remove_checked(\"MAIN_EXIT\")!=0&&\n"
        "       exit_code!=NF_EXIT_SUITE_DNS_STALLED)\n"
        "        exit_code=NF_EXIT_SUITE_STATUS_UNSAFE;\n"
        "    if(suite_scenet_finalize(\"NORMAL_RUNTIME_RETURN\")!=0&&\n"
        "       exit_code!=NF_EXIT_SUITE_DNS_STALLED&&\n"
        "       exit_code!=NF_EXIT_SUITE_STATUS_UNSAFE)\n"
        "        exit_code=16;\n\n"
        "    nf_ps5_status_remove(&app.status);\n"
        "    nf_reject_log_close();\n"
        "    if(exit_code==16||exit_code==NF_EXIT_SUITE_DNS_STALLED||\n"
        "       exit_code==NF_EXIT_SUITE_STATUS_UNSAFE){\n"
        "        nf_log_printf(\"[nanosuite] terminal-exit=%d singleton-lock=RETAINED_UNTIL_PROCESS_DEATH\\n\",exit_code);\n"
        "        nf_log_close();\n"
        "        _exit(exit_code);\n"
        "    }\n",
        "shared SceNet normal shutdown",
    )

    worker_exit_marker = (
        "        nf_ps5_status_remove(&app->status);\n"
        "        nf_ipfw_backend_ps5_close(&backend);\n"
        "        nf_reject_log_close();\n"
        "        nf_log_close();\n"
        "        _exit(NF_EXIT_WORKER_STALLED);\n"
    )
    worker_exit_insert = (
        "        (void)suite_global_status_remove_checked(\"WORKER_STALLED_EXIT\");\n"
        "        nf_ps5_status_remove(&app->status);\n"
        "        nf_ipfw_backend_ps5_close(&backend);\n"
        "        (void)suite_scenet_finalize(\"WORKER_STALLED_EXIT\");\n"
        "        nf_reject_log_close();\n"
        "        nf_log_close();\n"
        "        _exit(NF_EXIT_WORKER_STALLED);\n"
    )
    text = replace_once(
        text, worker_exit_marker, worker_exit_insert,
        "shared SceNet abnormal shutdown",
    )

    text = replace_once(
        text,
        'process-label=nanofirewall thread-name-rc=',
        'process-label=nanosuite thread-name-rc=',
        "process label log",
    )

    text = replace_once(
        text,
        '    printf("[nanofirewall] build-commit=%s custom-policy=official-mask-and-negative-cache-v3\\n",NF_BUILD_SHA);\n',
        '    printf("[nanofirewall] build-commit=%s custom-policy=official-mask-and-negative-cache-v3\\n",NF_BUILD_SHA);\n'
        '    nf_log_printf("[nanosuite] build-commit=%s firewall-base=%s bearssl=%s startup-path=COMMON\\n",\n'
        '                  NF_SUITE_BUILD_SHA,NF_BUILD_SHA,NF_BEARSSL_BUILD_SHA);\n',
        "common suite build provenance log",
    )

    text = replace_once(
        text,
        'NF_PS5_RUNTIME_DIR "/nanofirewall.log"',
        '"/data/nanosuite/nanosuite.log"',
        "suite main log",
    )
    text = replace_once(
        text,
        'NF_PS5_RUNTIME_DIR "/nanofirewall.prev.log"',
        '"/data/nanosuite/nanosuite.prev.log"',
        "suite previous log",
    )

    path.write_text(text, encoding="utf-8")



def patch_shared_scenet_backends(firewall: Path) -> None:
    route = firewall / "src" / "route_containment_ps5.c"
    text = route.read_text(encoding="utf-8")
    text = replace_once(
        text,
        '#include "secure_zero.h"\n',
        '#include "secure_zero.h"\n#include "nanosuite/suite_scenet_ps5.h"\n',
        "route shared include",
    )
    old = (
        "    int init_raw=c->net_init();\n"
        "    if(init_raw<0){\n"
        "        nf_log_printf(\"[nanofirewall] route-containment open=FAILED stage=sceNetInit raw=0x%08x; refusing getters or route mutations\\n\",\n"
        "                      (unsigned)init_raw);\n"
        "        dlclose(c->module);memset(c,0,sizeof(*c));return -1;\n"
        "    }\n"
        "    c->net_initialized=1;\n"
    )
    new = (
        "    int init_raw=0;\n"
        "    if(suite_scenet_ps5_init_raw(&init_raw)!=0||init_raw<0||\n"
        "       suite_scenet_ps5_client_acquire(SUITE_SCENET_CLIENT_ROUTE_GUARD)!=SUITE_SCENET_OK){\n"
        "        nf_log_printf(\"[nanosuite] route-containment shared-scenet=FAILED init-raw=0x%08x\\n\",(unsigned)init_raw);\n"
        "        dlclose(c->module);memset(c,0,sizeof(*c));return -1;\n"
        "    }\n"
        "    c->net_initialized=1;\n"
    )
    text = replace_once(text, old, new, "route shared acquire")
    old = (
        "    int term_raw=0;\n"
        "    if(c->net_initialized&&c->net_term)term_raw=c->net_term();\n"
        "    if(c->module)dlclose(c->module);\n"
    )
    new = (
        "    if(c->net_initialized&&\n"
        "       suite_scenet_ps5_client_release(SUITE_SCENET_CLIENT_ROUTE_GUARD)!=SUITE_SCENET_OK){\n"
        "        nf_log_puts(\"[nanosuite] route-containment shared-scenet release=FAILED\");\n"
        "        return -1;\n"
        "    }\n"
        "    c->net_initialized=0;\n"
        "    if(c->module)dlclose(c->module);\n"
    )
    text = replace_once(text, old, new, "route shared release")
    text = replace_once(
        text,
        '    nf_log_printf("[nanofirewall] route-containment close term-raw=0x%08x residual=0\\n",(unsigned)term_raw);\n',
        '    nf_log_puts("[nanosuite] route-containment close shared-scenet=LEASE_RELEASED residual=0");\n',
        "route shared close log",
    )
    route.write_text(text, encoding="utf-8")

    native = firewall / "src" / "native_selective_route_ps5.c"
    text = native.read_text(encoding="utf-8")
    text = replace_once(
        text,
        '#include "runtime_log.h"\n',
        '#include "runtime_log.h"\n#include "nanosuite/suite_scenet_ps5.h"\n',
        "native shared include",
    )
    old = (
        "    int raw=s->net_init();\n"
        "    if(raw<0){\n"
        "        nf_log_printf(\"[nanofirewall] native-selective open=FAILED stage=sceNetInit raw=0x%08x\\n\",(unsigned)raw);\n"
        "        dlclose(s->module);free(s);return -1;\n"
        "    }\n"
        "    s->net_initialized=1;ctx->opaque=s;ctx->opened=1;\n"
    )
    new = (
        "    int raw=0;\n"
        "    if(suite_scenet_ps5_init_raw(&raw)!=0||raw<0||\n"
        "       suite_scenet_ps5_client_acquire(SUITE_SCENET_CLIENT_NATIVE_SELECTIVE)!=SUITE_SCENET_OK){\n"
        "        nf_log_printf(\"[nanosuite] native-selective shared-scenet=FAILED init-raw=0x%08x\\n\",(unsigned)raw);\n"
        "        dlclose(s->module);free(s);return -1;\n"
        "    }\n"
        "    s->net_initialized=1;ctx->opaque=s;ctx->opened=1;\n"
    )
    text = replace_once(text, old, new, "native shared acquire")
    text = replace_once(
        text,
        "        if(s&&s->net_initialized&&s->net_term)(void)s->net_term();\n",
        "        if(s&&s->net_initialized){\n"
        "            suite_scenet_result shared=suite_scenet_ps5_client_release(SUITE_SCENET_CLIENT_NATIVE_SELECTIVE);\n"
        "            if(shared!=SUITE_SCENET_OK){\n"
        "                nf_log_printf(\"[nanosuite] native-selective recovery shared-scenet release=FAILED result=%s ownership=RETAINED\\n\",\n"
        "                              suite_scenet_result_name(shared));\n"
        "                return -1;\n"
        "            }\n"
        "            s->net_initialized=0;\n"
        "        }\n",
        "native recovery shared release",
    )
    old = (
        "    int raw=0;if(s->net_initialized&&s->net_term)raw=s->net_term();\n"
        "    if(s->module)dlclose(s->module);free(s);\n"
    )
    new = (
        "    if(s->net_initialized&&\n"
        "       suite_scenet_ps5_client_release(SUITE_SCENET_CLIENT_NATIVE_SELECTIVE)!=SUITE_SCENET_OK){\n"
        "        nf_log_puts(\"[nanosuite] native-selective shared-scenet release=FAILED\");\n"
        "        return -1;\n"
        "    }\n"
        "    s->net_initialized=0;\n"
        "    if(s->module)dlclose(s->module);free(s);\n"
    )
    text = replace_once(text, old, new, "native shared release")
    text = replace_once(
        text,
        '    nf_log_printf("[nanofirewall] native-selective close=COMPLETE term-raw=0x%08x\\n",(unsigned)raw);\n',
        '    nf_log_puts("[nanosuite] native-selective close=COMPLETE shared-scenet=LEASE_RELEASED");\n',
        "native shared close log",
    )
    native.write_text(text, encoding="utf-8")

    dump = firewall / "src" / "sce_net_dump_ps5.c"
    text = dump.read_text(encoding="utf-8")
    text = replace_once(
        text,
        '#include "runtime_log.h"\n',
        '#include "runtime_log.h"\n#include "nanosuite/suite_scenet_ps5.h"\n',
        "dump shared include",
    )
    old = (
        "    int init_raw=g_dump.net_init();\n"
        "    if(init_raw<0) {\n"
        "        nf_log_printf(\"[nanofirewall] SCE_NET_DUMP_PROBE status=UNAVAILABLE stage=sceNetInit raw=0x%08x\\n\",\n"
        "                      (unsigned)init_raw);\n"
        "        dlclose(g_dump.module);reset_state();return -1;\n"
        "    }\n"
        "    g_dump.net_initialized=1;\n"
    )
    new = (
        "    int init_raw=0;\n"
        "    if(suite_scenet_ps5_init_raw(&init_raw)!=0||init_raw<0){\n"
        "        g_dump_shared_scenet_compromised=1;\n"
        "        nf_log_printf(\"[nanosuite] SCE_NET_DUMP_PROBE shared-scenet=COMPROMISED stage=INIT_RAW raw=0x%08x\\n\",(unsigned)init_raw);\n"
        "        return -2;\n"
        "    }\n"
        "    suite_scenet_result shared=suite_scenet_ps5_client_acquire(SUITE_SCENET_CLIENT_DUMP);\n"
        "    if(shared!=SUITE_SCENET_OK){\n"
        "        g_dump_shared_scenet_compromised=1;\n"
        "        nf_log_printf(\"[nanosuite] SCE_NET_DUMP_PROBE shared-scenet=COMPROMISED stage=ACQUIRE result=%s ownership=RETAINED\\n\",\n"
        "                      suite_scenet_result_name(shared));\n"
        "        return -2;\n"
        "    }\n"
        "    g_dump.net_initialized=1;\n"
    )
    text = replace_once(text, old, new, "dump shared acquire")
    text = replace_once(
        text,
        "static nf_sce_dump_state g_dump={.dump_id=-1};\n",
        "static nf_sce_dump_state g_dump={.dump_id=-1};\n"
        "static int g_dump_shared_scenet_compromised=0;\n",
        "dump shared compromise latch",
    )
    text = replace_once(
        text,
        "int nf_sce_net_dump_start(void) {\n"
        "    if(g_dump.active)return 0;\n",
        "int nf_sce_net_dump_start(void) {\n"
        "    if(g_dump_shared_scenet_compromised)return -2;\n"
        "    if(g_dump.active)return 0;\n",
        "dump compromised start gate",
    )
    text = replace_once(
        text,
        "    if(id<0) {\n"
        "        nf_log_printf(\"[nanofirewall] SCE_NET_DUMP_PROBE status=UNAVAILABLE stage=sceNetDumpCreate raw=0x%08x direct-bpf=KNOWN_UNAVAILABLE\\n\",\n"
        "                      (unsigned)id);\n"
        "        (void)g_dump.net_term();dlclose(g_dump.module);reset_state();return -1;\n"
        "    }\n",
        "    if(id<0) {\n"
        "        nf_log_printf(\"[nanofirewall] SCE_NET_DUMP_PROBE status=UNAVAILABLE stage=sceNetDumpCreate raw=0x%08x direct-bpf=KNOWN_UNAVAILABLE\\n\",\n"
        "                      (unsigned)id);\n"
        "        suite_scenet_result shared=suite_scenet_ps5_client_release(SUITE_SCENET_CLIENT_DUMP);\n"
        "        if(shared!=SUITE_SCENET_OK){\n"
        "            g_dump_shared_scenet_compromised=1;\n"
        "            nf_log_printf(\"[nanosuite] SCE_NET_DUMP_PROBE cleanup=COMPROMISED stage=DUMP_CREATE release=%s ownership=RETAINED\\n\",\n"
        "                          suite_scenet_result_name(shared));\n"
        "            return -2;\n"
        "        }\n"
        "        g_dump.net_initialized=0;dlclose(g_dump.module);reset_state();return -1;\n"
        "    }\n",
        "dump create failure shared cleanup",
    )
    text = replace_once(
        text,
        "        (void)g_dump.dump_destroy(g_dump.dump_id);\n"
        "        (void)g_dump.net_term();dlclose(g_dump.module);reset_state();return -1;\n",
        "        int destroy_raw=g_dump.dump_destroy(g_dump.dump_id);\n"
        "        if(destroy_raw!=0){\n"
        "            g_dump_shared_scenet_compromised=1;\n"
        "            nf_log_printf(\"[nanosuite] SCE_NET_DUMP_PROBE cleanup=COMPROMISED stage=BUFFER_ALLOC dump-destroy-raw=0x%08x ownership=RETAINED\\n\",\n"
        "                          (unsigned)destroy_raw);\n"
        "            return -2;\n"
        "        }\n"
        "        g_dump.dump_id=-1;\n"
        "        suite_scenet_result shared=suite_scenet_ps5_client_release(SUITE_SCENET_CLIENT_DUMP);\n"
        "        if(shared!=SUITE_SCENET_OK){\n"
        "            g_dump_shared_scenet_compromised=1;\n"
        "            nf_log_printf(\"[nanosuite] SCE_NET_DUMP_PROBE cleanup=COMPROMISED stage=BUFFER_ALLOC release=%s ownership=RETAINED\\n\",\n"
        "                          suite_scenet_result_name(shared));\n"
        "            return -2;\n"
        "        }\n"
        "        g_dump.net_initialized=0;dlclose(g_dump.module);reset_state();return -1;\n",
        "dump allocation failure shared cleanup",
    )
    text = replace_once(
        text,
        "    if(g_dump.dump_id>=0&&g_dump.dump_destroy) {\n"
        "        int raw=g_dump.dump_destroy(g_dump.dump_id);\n"
        "        nf_log_printf(\"[nanofirewall] SCE_NET_DUMP_PROBE shutdown=sceNetDumpDestroy raw=0x%08x\\n\",(unsigned)raw);\n"
        "    }\n"
        "    free(g_dump.buffer);g_dump.buffer=NULL;\n",
        "    if(g_dump.dump_id>=0&&g_dump.dump_destroy) {\n"
        "        int raw=g_dump.dump_destroy(g_dump.dump_id);\n"
        "        nf_log_printf(\"[nanofirewall] SCE_NET_DUMP_PROBE shutdown=sceNetDumpDestroy raw=0x%08x\\n\",(unsigned)raw);\n"
        "        if(raw!=0){g_dump_shared_scenet_compromised=1;return;}\n"
        "        g_dump.dump_id=-1;\n"
        "    }\n"
        "    free(g_dump.buffer);g_dump.buffer=NULL;\n",
        "dump destroy fail-closed",
    )
    old = (
        "    if(g_dump.net_initialized&&g_dump.net_term) {\n"
        "        int raw=g_dump.net_term();\n"
        "        nf_log_printf(\"[nanofirewall] SCE_NET_DUMP_PROBE shutdown=sceNetTerm raw=0x%08x\\n\",(unsigned)raw);\n"
        "    }\n"
    )
    new = (
        "    if(g_dump.net_initialized) {\n"
        "        suite_scenet_result shared=suite_scenet_ps5_client_release(SUITE_SCENET_CLIENT_DUMP);\n"
        "        nf_log_printf(\"[nanosuite] SCE_NET_DUMP_PROBE shutdown=shared-scenet-release result=%s\\n\",\n"
        "                      suite_scenet_result_name(shared));\n"
        "        if(shared!=SUITE_SCENET_OK){g_dump_shared_scenet_compromised=1;return;}\n"
        "        g_dump.net_initialized=0;\n"
        "    }\n"
    )
    text = replace_once(text, old, new, "dump shared release")
    text += (
        "\nint nf_sce_net_dump_shared_scenet_compromised(void){\n"
        "    return g_dump_shared_scenet_compromised;\n"
        "}\n"
    )
    dump.write_text(text, encoding="utf-8")

    dump_header = firewall / "src" / "sce_net_dump_ps5.h"
    text = dump_header.read_text(encoding="utf-8")
    text = replace_once(
        text,
        "void nf_sce_net_dump_stop(void);\n",
        "void nf_sce_net_dump_stop(void);\n"
        "int nf_sce_net_dump_shared_scenet_compromised(void);\n",
        "dump shared compromise query declaration",
    )
    dump_header.write_text(text, encoding="utf-8")

    sony = firewall / "src" / "sony_adapter.c"
    text = sony.read_text(encoding="utf-8")
    text = replace_once(
        text,
        '#include "sony_adapter.h"\n',
        '#include "sony_adapter.h"\n#include "nanosuite/suite_scenet_ps5.h"\n',
        "sony shared include",
    )
    old = (
        "    int raw = a->net_init();\n"
        "    if (!raw_success(a, NF_NATIVE_OP_NET_INIT, raw)) {\n"
        "        dlclose(a->module);\n"
        "        memset(a, 0, sizeof(*a));\n"
        "        return NF_SONY_ADAPTER_NET_INIT_FAILED;\n"
        "    }\n"
        "    a->net_initialized = 1;\n"
    )
    new = (
        "    int raw=0;\n"
        "    if(suite_scenet_ps5_init_raw(&raw)!=0||\n"
        "       !raw_success(a,NF_NATIVE_OP_NET_INIT,raw)||\n"
        "       suite_scenet_ps5_client_acquire(SUITE_SCENET_CLIENT_SONY_ADAPTER)!=SUITE_SCENET_OK){\n"
        "        dlclose(a->module);memset(a,0,sizeof(*a));\n"
        "        return NF_SONY_ADAPTER_NET_INIT_FAILED;\n"
        "    }\n"
        "    if(a->qualification.native_abi.success_known[NF_NATIVE_OP_NET_TERM]&&\n"
        "       suite_scenet_ps5_require_term_raw(\n"
        "           a->qualification.native_abi.success_raw[NF_NATIVE_OP_NET_TERM])!=SUITE_SCENET_OK){\n"
        "        suite_scenet_result shared=suite_scenet_ps5_client_release(SUITE_SCENET_CLIENT_SONY_ADAPTER);\n"
        "        if(shared!=SUITE_SCENET_OK){\n"
        "            nf_log_printf(\"[nanosuite] sony-adapter shared-scenet release=FAILED result=%s ownership=RETAINED\\n\",\n"
        "                          suite_scenet_result_name(shared));\n"
        "            return NF_SONY_ADAPTER_NET_INIT_FAILED;\n"
        "        }\n"
        "        dlclose(a->module);memset(a,0,sizeof(*a));\n"
        "        return NF_SONY_ADAPTER_NET_INIT_FAILED;\n"
        "    }\n"
        "    a->net_initialized=1;\n"
    )
    text = replace_once(text, old, new, "sony shared acquire")
    old = (
        "    if (a->net_initialized) {\n"
        "        if (!a->net_term ||\n"
        "            !raw_success(a, NF_NATIVE_OP_NET_TERM, a->net_term()))\n"
        "            result = -1;\n"
        "        a->net_initialized = 0;\n"
        "    }\n"
    )
    new = (
        "    if(a->net_initialized){\n"
        "        if(suite_scenet_ps5_client_release(SUITE_SCENET_CLIENT_SONY_ADAPTER)!=SUITE_SCENET_OK)\n"
        "            return -1;\n"
        "        a->net_initialized=0;\n"
        "    }\n"
    )
    text = replace_once(text, old, new, "sony shared release")
    sony.write_text(text, encoding="utf-8")


def write_manifest(suite: Path, firewall: Path) -> None:
    lock = json.loads((suite / "COMPONENTS.lock").read_text(encoding="utf-8"))
    firewall_component = lock["components"]["firewall"]
    dns_component = lock["components"]["dns"]
    if firewall_component["integration_source_sha"] != FIREWALL_SHA:
        fail("COMPONENTS.lock Firewall integration pin does not match transform")
    if dns_component["integration_source_sha"] != DNS_INTEGRATION_SHA:
        fail("COMPONENTS.lock DNS integration pin does not match extracted policy/runtime source")
    lock_semantic = json.dumps(
        lock, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    lock_sha256 = hashlib.sha256(lock_semantic).hexdigest()
    manifest = {
        "schema": 2,
        "suite_source_sha": git_head(suite),
        "firewall_validated_release_sha": firewall_component["validated_release_sha"],
        "firewall_integration_source_sha": firewall_component["integration_source_sha"],
        "dns_validated_release_sha": dns_component["validated_release_sha"],
        "dns_integration_source_sha": dns_component["integration_source_sha"],
        "ps5_sdk_sha": PS5_SDK_SHA,
        "bearssl_sha": BEARSSL_SHA,
        "components_lock_sha256": lock_sha256,
        "integration": "single-elf-shared-scenet-dns-worker-suite-status-v2",
        "runtime_root": "/data/nanosuite",
        "public_status": "/data/nanosuite/status.bin",
        "primary_log": "/data/nanosuite/nanosuite.log",
        "singleton_lock": "/data/nanosuite/nanosuite.lock",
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
    require_clean_tracked_tree(suite, "nanoSUITE")
    require_clean_tracked_tree(firewall, "pinned nanoFIREWALL")
    if not (suite / "COMPONENTS.lock").is_file():
        fail("suite root missing COMPONENTS.lock")
    validate_component_lock(suite)
    bearssl_script = firewall / "tools" / "build_bearssl.sh"
    if not bearssl_script.is_file():
        fail("pinned Firewall tree missing tools/build_bearssl.sh")
    bearssl_text = bearssl_script.read_text(encoding="utf-8")
    if f"ref={BEARSSL_SHA}" not in bearssl_text:
        fail(
            "pinned Firewall BearSSL ref does not match manifest provenance "
            f"{BEARSSL_SHA}"
        )
    copy_suite_sources(suite, firewall)
    patch_runtime_paths(firewall)
    patch_makefile(firewall)
    patch_runtime_main(firewall)
    patch_shared_scenet_backends(firewall)
    write_manifest(suite, firewall)

    runtime = (firewall / "src" / "runtime_main.c").read_text(encoding="utf-8")
    if runtime.count("suite_dns_supervisor_start(&suite_dns)") != 1:
        fail("packet DNS supervisor start injection count mismatch")
    if runtime.count("suite_dns_supervisor_tick(&suite_dns)") != 1:
        fail("packet DNS supervisor tick injection count mismatch")
    if runtime.count("suite_dns_supervisor_stop(&suite_dns)") != 1:
        fail("packet DNS supervisor stop injection count mismatch")
    if runtime.count("suite_dns_supervisor_start(&route_dns)") != 1:
        fail("route DNS supervisor start injection count mismatch")
    if runtime.count("suite_dns_supervisor_tick(&route_dns)") != 1:
        fail("route DNS supervisor tick injection count mismatch")
    if runtime.count("suite_dns_supervisor_stop(&route_dns)") != 1:
        fail("route DNS supervisor stop injection count mismatch")
    if "suite_scenet_ps5_client_acquire(SUITE_SCENET_CLIENT_DNS)" in runtime or \
       "suite_scenet_ps5_client_release(SUITE_SCENET_CLIENT_DNS)" in runtime:
        fail("runtime_main must not bypass DNS supervisor lease ownership")

    packet_function = runtime.split("static int run_packet_runtime(", 1)[1].split(
        "static int run_observe_runtime", 1
    )[0]
    dns_start_at = packet_function.index("suite_dns_supervisor_start(&suite_dns)")
    updater_dns_probe_at = packet_function.index(
        "suite_dns_supervisor_status(&suite_dns,&updater_dns_status)"
    )
    updater_lease_at = packet_function.index(
        "suite_scenet_ps5_client_acquire(SUITE_SCENET_CLIENT_FIREWALL_UPDATE)"
    )
    updater_create_at = packet_function.index(
        "pthread_create(&update.thread,NULL,update_worker,&update)"
    )
    if not (
        dns_start_at < updater_dns_probe_at < updater_lease_at < updater_create_at
    ):
        fail(
            "Firewall updater must prove integrated DNS listener readiness "
            "before SceNet lease/thread creation"
        )
    for required in (
        "updater_dns_status.worker_alive",
        "updater_dns_status.ipv4_listener_active",
        "github-update=SKIPPED reason=INTEGRATED_DNS_LISTENER_UNAVAILABLE",
    ):
        if required not in packet_function:
            fail(f"Firewall updater DNS readiness contract missing: {required}")
    for required in (
        "dns=COMPROMISED reason=SCENET_LEASE_",
        "dns-runtime=COMPROMISED reason=SCENET_OWNERSHIP_",
        "result=NF_PACKET_RUNTIME_COMPROMISED",
        "g_running=0",
    ):
        if required not in packet_function:
            fail(f"packet DNS ownership fail-closed contract missing: {required}")
    if "dns=DEGRADED reason=SCENET_LEASE_" in packet_function:
        fail("SceNet lease ambiguity is mislabeled as retryable DNS degradation")

    main_function = runtime.split("int main(void) {", 1)[1]
    if (
        '[nanosuite] build-commit=%s firewall-base=%s bearssl=%s startup-path=COMMON'
        not in main_function
        or "NF_SUITE_BUILD_SHA,NF_BUILD_SHA,NF_BEARSSL_BUILD_SHA" not in main_function
    ):
        fail("common startup path does not log exact suite/firewall provenance")
    suite_lock_at = main_function.index("nf_ps5_lock_acquire(NF_PS5_LOCK_PATH")
    legacy_guard_at = main_function.index("suite_legacy_residents_probe(&legacy_path)")
    log_open_at = main_function.index("nf_log_open(")
    status_preflight_at = main_function.index(
        "suite_global_status_preflight_clear("
    )
    privilege_at = main_function.index("suite_ps5_inspect_authid(&suite_observed_authid)")
    scenet_open_at = main_function.index("suite_scenet_ps5_open()")
    dns_abi_at = main_function.index("dns-scenet-abi=UNQUALIFIED")
    first_runtime_at = min(
        main_function.index("run_packet_runtime(&app"),
        main_function.index("run_route_runtime(&app"),
    )
    if not (
        suite_lock_at < legacy_guard_at < log_open_at <
        status_preflight_at < privilege_at < scenet_open_at <
        dns_abi_at < first_runtime_at
    ):
        fail(
            "startup ownership/status/DNS ABI gates must precede "
            "Firewall runtime admission"
        )
    for required in (
        "suite_scenet_ps5_require_term_raw(0)",
        "init_raw_rc!=0||init_raw!=0",
        "expected-init=0",
        "expected-term=0",
        "dns-abi=%s",
        "INIT0_TERM0",
        'suite_scenet_finalize("DNS_SCENET_ABI_REJECT")',
    ):
        if required not in main_function:
            fail(f"DNS SceNet exact ABI contract missing: {required}")

    term_failed_gate = main_function.index(
        "if(net_rc==SUITE_SCENET_TERM_FAILED)"
    )
    term_failed_exit = main_function.index("_exit(20)", term_failed_gate)
    term_failed_unlock = main_function.index(
        "nf_ps5_lock_release(&lock_fd)", term_failed_gate
    )
    if not (term_failed_gate < term_failed_exit < term_failed_unlock):
        fail(
            "ambiguous SceNet startup cleanup can release singleton before process death"
        )
    terminal_gate = main_function.index(
        "if(exit_code==16||exit_code==NF_EXIT_SUITE_DNS_STALLED"
    )
    terminal_exit = main_function.index("_exit(exit_code)", terminal_gate)
    final_unlock = main_function.rindex("nf_ps5_lock_release(&lock_fd)")
    if terminal_exit >= final_unlock:
        fail("terminal fail-closed exit can release singleton before _exit")
    if "singleton-lock=RETAINED_UNTIL_PROCESS_DEATH" not in main_function[
        terminal_gate:terminal_exit
    ]:
        fail("terminal singleton-retention diagnostic missing")
    privilege_source = (
        firewall / "src" / "nanosuite" / "suite_privilege_ps5.c"
    ).read_text(encoding="utf-8")
    privilege_header = (
        firewall / "src" / "nanosuite" / "suite_privilege_ps5.h"
    ).read_text(encoding="utf-8")
    if "kernel_get_ucred_authid" not in privilege_source:
        fail("integrated AuthID diagnostics do not inspect current identity")
    if "kernel_set_ucred_authid" in privilege_source or        "kernel_set_ucred_authid" in privilege_header:
        fail("integrated AuthID diagnostics must never mutate process identity")
    if "result is not DNS admission authority" not in privilege_header:
        fail("AuthID observation is not explicitly separated from DNS admission")
    for required in (
        "mutation=NONE admission=LISTENER_CAPABILITY",
        "dns-admission=%s",
        "admission=LISTENER_CAPABILITY firewall=ROUTE_ISOLATION_V1",
    ):
        if required not in runtime:
            fail(f"capability-based DNS admission diagnostic missing: {required}")
    for forbidden in (
        "AUTHID_PREP_FAILED",
        "AUTHID_NOT_PREPROVISIONED",
        "NOT_ACQUIRED_AUTHID",
        "MISMATCH_DNS_WILL_DEGRADE",
        "UNPROVEN_DNS_WILL_DEGRADE",
        "g_suite_dns_privileged",
        "suite_dns_privileged",
    ):
        if forbidden in runtime:
            fail(f"stale AuthID admission gate remains: {forbidden}")

    global_status_function = runtime.split(
        "static int suite_publish_global_status_values(", 1
    )[1].split(
        "static void suite_firewall_status_projection(", 1
    )[0]
    if "nf_ipfw_qualification_allows_runtime" in global_status_function or "13,60" in global_status_function:
        fail("global status must consume already-qualified assurance, not re-qualify a hardcoded firmware")
    for required in (
        "SUITE_STATUS_FLAG_DNS_WORKER",
        "SUITE_STATUS_FLAG_DNS_IPV4",
        "SUITE_STATUS_FLAG_DNS_IPV6",
        "SUITE_STATUS_FLAG_DNS_CONFIG_FALLBACK",
        "dns_status.config_fallback",
        "record.dns_queries=dns_status.queries",
        "record.dns_local_responses=dns_status.local_responses",
    ):
        if required not in global_status_function:
            fail(f"global DNS status evidence missing: {required}")

    status_header = (
        firewall / "src" / "nanosuite" / "suite_status_wire.h"
    ).read_text(encoding="utf-8")
    if "#define SUITE_STATUS_FLAG_DNS_CONFIG_FALLBACK 0x00000010u" not in status_header:
        fail("DNS config fallback status flag ABI missing")

    legacy_guard_source = (
        firewall / "src" / "nanosuite" / "suite_legacy_guard.c"
    ).read_text(encoding="utf-8")
    for required in (
        'open(path, O_RDWR | O_NOFOLLOW | O_NONBLOCK)',
        "fcntl(fd, F_GETLK, &probe)",
        "st.st_nlink != 1",
        "errno == ENOENT ? SUITE_LEGACY_CLEAR",
    ):
        if required not in legacy_guard_source:
            fail(f"legacy resident guard contract missing: {required}")
    for forbidden in ("O_CREAT", "F_SETLK", "unlink(", "remove("):
        if forbidden in legacy_guard_source:
            fail(f"legacy resident guard has side effect: {forbidden}")

    if runtime.count("suite_legacy_residents_probe(&legacy_path)") != 3:
        fail("legacy resident guard must cover startup, packet runtime and route runtime")
    packet_function = runtime.split("static int run_packet_runtime(", 1)[1].split(
        "static int run_observe_runtime", 1
    )[0]
    for required in (
        "suite_next_legacy_probe",
        "runtime-conflict legacy-resident=",
        "result=NF_PACKET_RUNTIME_COMPROMISED",
        "firewall=RETAIN_FAIL_CLOSED",
    ):
        if required not in packet_function:
            fail(f"packet legacy runtime guard missing: {required}")
    route_function_for_guard = runtime.split(
        "static int run_route_runtime(", 1
    )[1].split("int main(void)", 1)[0]
    for required in (
        "route_next_legacy_probe",
        "route_legacy_conflict=1",
        "result=NF_RUNTIME_COMPROMISED",
        "route-firewall=RETAIN_FAIL_CLOSED",
        "route-fallback legacy conflict: retaining route isolation and Sony SceNet lease",
        "route-restore=COMPLETE status-publication=FAILED; Sony close remains safe",
        "route-restore=failed-or-compromised; retaining Sony SceNet lease and native recovery context",
        "return 16;",
    ):
        if required not in route_function_for_guard:
            fail(f"route legacy runtime guard missing: {required}")

    packet_dns_stop_at = runtime.index("suite_dns_supervisor_stop(&suite_dns)")
    packet_status_remove_at = runtime.index(
        'suite_global_status_remove_checked("PACKET_PRE_FIREWALL_RESTORE")',
        packet_dns_stop_at,
    )
    packet_route_restore_at = runtime.index(
        "nf_native_selective_route_ps5_restore(&native_selective)",
        packet_status_remove_at,
    )
    if not (
        packet_dns_stop_at < packet_status_remove_at < packet_route_restore_at
    ):
        fail(
            "packet shutdown must drain DNS and prove public-status removal "
            "before selective route restoration"
        )

    route_function = runtime.split("static int run_route_runtime(", 1)[1].split(
        "int main(void)", 1
    )[0]
    for required in (
        "route-fallback dns=COMPROMISED reason=SCENET_OWNERSHIP_",
        "route-fallback dns-runtime=COMPROMISED reason=SCENET_OWNERSHIP_",
        "runtime.session.state=NF_STATE_DEGRADED",
        "route-firewall=RETAIN_FAIL_CLOSED",
    ):
        if required not in route_function:
            fail(f"route DNS ownership fail-closed contract missing: {required}")
    route_dns_stop_at = route_function.index(
        "suite_dns_supervisor_stop(&route_dns)"
    )
    route_status_remove_at = route_function.index(
        'suite_global_status_remove_checked("ROUTE_PRE_RESTORE")',
        route_dns_stop_at,
    )
    route_restore_at = route_function.index(
        "nf_runtime_restore(&runtime)", route_status_remove_at
    )
    sony_close_at = route_function.index(
        "nf_sony_adapter_close(&sony)", route_restore_at
    )
    if not (
        route_dns_stop_at < route_status_remove_at <
        route_restore_at < sony_close_at
    ):
        fail(
            "route shutdown must drain DNS, prove public-status removal, "
            "restore routes, then release Sony lease"
        )

    supervisor = (
        firewall / "src" / "nanosuite" / "suite_dns_supervisor.c"
    ).read_text(encoding="utf-8")
    supervisor_header = (
        firewall / "src" / "nanosuite" / "suite_dns_supervisor.h"
    ).read_text(encoding="utf-8")
    if "privileged" in supervisor or "privileged" in supervisor_header:
        fail("DNS supervisor must not gate listener admission on AuthID")
    if runtime.count("suite_dns_supervisor_init(&suite_dns") != 1 or        runtime.count("suite_dns_supervisor_init(&route_dns") != 1:
        fail("DNS supervisor initialization count mismatch")
    if "suite_dns_enabled,NULL" not in runtime or        "route_dns_enabled,NULL" not in runtime:
        fail("integrated DNS supervisor is not capability-admitted")

    if supervisor.count(
        "suite_scenet_ps5_client_acquire(client)"
    ) != 1 or supervisor.count(
        "supervisor->lease_ops.acquire(SUITE_SCENET_CLIENT_DNS)"
    ) != 1:
        fail("DNS supervisor acquire indirection contract mismatch")
    if supervisor.count(
        "suite_scenet_ps5_client_release(client)"
    ) != 1 or supervisor.count(
        "supervisor->lease_ops.release(SUITE_SCENET_CLIENT_DNS)"
    ) != 1:
        fail("DNS supervisor release indirection contract mismatch")
    stop_function = supervisor.split(
        "int suite_dns_supervisor_stop(", 1
    )[1].split(
        "int suite_dns_supervisor_status(", 1
    )[0]
    if stop_function.index(
        "suite_dns_bridge_stop(&supervisor->bridge)"
    ) > stop_function.index(
        "supervisor->lease_ops.release"
    ):
        fail("DNS bridge teardown must precede SceNet lease release")

    direct_calls = {
        "src/route_containment_ps5.c": ("c->net_init()", "c->net_term()"),
        "src/native_selective_route_ps5.c": ("s->net_init()", "s->net_term()"),
        "src/sce_net_dump_ps5.c": ("g_dump.net_init()", "g_dump.net_term()"),
        "src/sony_adapter.c": ("a->net_init()", "a->net_term()"),
    }
    for relative, forbidden_calls in direct_calls.items():
        generated = (firewall / relative).read_text(encoding="utf-8")
        for forbidden in forbidden_calls:
            if forbidden in generated:
                fail(f"{relative}: direct SceNet lifecycle call remains: {forbidden}")
        if "(void)suite_scenet_ps5_client_release" in generated:
            fail(f"{relative}: shared SceNet release result is ignored")

    dump_source = (firewall / "src" / "sce_net_dump_ps5.c").read_text(
        encoding="utf-8"
    )
    dump_header = (firewall / "src" / "sce_net_dump_ps5.h").read_text(
        encoding="utf-8"
    )
    for required in (
        "g_dump_shared_scenet_compromised=1",
        "nf_sce_net_dump_shared_scenet_compromised(void)",
        "ownership=RETAINED",
    ):
        if required not in dump_source:
            fail(f"dump observer shared-owner contract missing: {required}")
    if "nf_sce_net_dump_shared_scenet_compromised(void);" not in dump_header:
        fail("dump observer shared-owner query declaration missing")
    for required in (
        "nf_sce_net_dump_shared_scenet_compromised()",
        "SCE_NET_DUMP_PROBE owner=COMPROMISED",
        "SCE_NET_DUMP_PROBE shutdown-owner=COMPROMISED",
        "dump SceNet ownership compromised; route/IPFW restoration retained",
    ):
        if required not in runtime:
            fail(f"packet runtime dump compromise propagation missing: {required}")

    native_generated = (
        firewall / "src" / "native_selective_route_ps5.c"
    ).read_text(encoding="utf-8")
    if "native-selective recovery shared-scenet release=FAILED" not in native_generated:
        fail("native recovery can hide shared SceNet release failure")

    sony_generated = (firewall / "src" / "sony_adapter.c").read_text(
        encoding="utf-8"
    )
    if "sony-adapter shared-scenet release=FAILED" not in sony_generated:
        fail("Sony adapter rollback can hide shared SceNet release failure")

    shared = (firewall / "src" / "nanosuite" / "suite_scenet_ps5.c").read_text(
        encoding="utf-8"
    )
    if shared.count('dlsym(g_net.module, "sceNetInit")') != 1:
        fail("shared SceNet owner must resolve sceNetInit exactly once")
    if shared.count('dlsym(g_net.module, "sceNetTerm")') != 1:
        fail("shared SceNet owner must resolve sceNetTerm exactly once")

    engine = (firewall / "src" / "nanosuite" / "dns_engine.c").read_text(
        encoding="utf-8"
    )
    for forbidden in ("sceNetInit", "sceNetTerm", "sigaction(", "resident.lock"):
        if forbidden in engine:
            fail(f"DNS engine unexpectedly owns process/network lifecycle: {forbidden}")
    if "(void)pthread_mutex_destroy" in engine or \
       "if (pthread_mutex_destroy(&(*engine)->listener_lock) != 0)" not in engine:
        fail("DNS engine listener mutex teardown result is not fail-closed")

    print("prepared nanoSUITE PS5 integration tree")
    print("firewall:", FIREWALL_SHA)
    print("suite:", git_head(suite))


if __name__ == "__main__":
    main()
