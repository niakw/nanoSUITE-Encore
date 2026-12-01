#!/usr/bin/env python3
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]
SOURCE=(ROOT/"src"/"suite_scenet_ps5.c").read_text(encoding="utf-8")
HEADER=(ROOT/"src"/"suite_scenet_ps5.h").read_text(encoding="utf-8")

class SharedSceNetContract(unittest.TestCase):
    def test_dns_and_firewall_updater_have_explicit_client_leases(self):
        self.assertIn("SUITE_SCENET_CLIENT_DNS",HEADER)
        self.assertIn("SUITE_SCENET_CLIENT_FIREWALL_UPDATE",HEADER)
        self.assertIn("client_leases[SUITE_SCENET_CLIENT_COUNT]",SOURCE)

    def test_one_init_and_one_term_resolution(self):
        self.assertEqual(SOURCE.count('dlsym(g_net.module, "sceNetInit")'),1)
        self.assertEqual(SOURCE.count('dlsym(g_net.module, "sceNetTerm")'),1)

    def test_client_leases_cannot_become_init_or_term_owner(self):
        acquire=SOURCE.split(
            "suite_scenet_result suite_scenet_ps5_client_acquire(",1
        )[1].split(
            "suite_scenet_result suite_scenet_ps5_client_release(",1
        )[0]
        release=SOURCE.split(
            "suite_scenet_result suite_scenet_ps5_client_release(",1
        )[1].split(
            "int suite_scenet_ps5_init_raw(",1
        )[0]
        self.assertIn("if (!base_owner_consistent())",acquire)
        self.assertLess(
            acquire.index("if (!base_owner_consistent())"),
            acquire.index("suite_net_acquire(&g_net.owner)"),
        )
        self.assertIn("if (rc != SUITE_NET_ALREADY_ACTIVE)",acquire)
        self.assertNotIn("rc != SUITE_NET_OK",acquire)

        self.assertIn("if (!base_owner_consistent())",release)
        self.assertLess(
            release.index("if (!base_owner_consistent())"),
            release.index("suite_net_release(&g_net.owner)"),
        )
        self.assertIn("if (rc != SUITE_NET_DEFERRED)",release)
        self.assertNotIn("rc != SUITE_NET_OK",release)

    def test_final_close_validates_aggregate_owner_before_pool_destroy(self):
        close=SOURCE.split("suite_scenet_result suite_scenet_ps5_close(",1)[1]
        consistency=close.index("if (!base_owner_consistent())")
        destroy=close.index("g_net.pool_destroy(g_net.pool_id)")
        self.assertLess(consistency,destroy)

    def test_shared_pool_is_exactly_64k(self):
        self.assertIn("#define SUITE_SCENET_POOL_BYTES (64 * 1024)",SOURCE)
        self.assertIn(
            'g_net.pool_create("nanosuite", SUITE_SCENET_POOL_BYTES, 0)',
            SOURCE,
        )

    def test_close_checks_clients_before_pool_destroy_before_term(self):
        close=SOURCE.split("suite_scenet_result suite_scenet_ps5_close(",1)[1]
        clients=close.index("if (client_total() != 0)")
        destroy=close.index("g_net.pool_destroy(g_net.pool_id)")
        release=close.index("suite_net_release(&g_net.owner)")
        self.assertLess(clients,destroy)
        self.assertLess(destroy,release)

    def test_pool_destroy_failure_cannot_term(self):
        close=SOURCE.split("suite_scenet_result suite_scenet_ps5_close(",1)[1]
        block=close.split("if (g_net.pool_id >= 0)",1)[1].split(
            "rc = suite_net_release(&g_net.owner)",1
        )[0]
        self.assertIn(
            "g_net.close_failure = SUITE_SCENET_POOL_FAILED",
            block,
        )
        self.assertIn("return g_net.close_failure",block)
        self.assertNotIn("suite_net_release(&g_net.owner)",block)

    def test_pool_create_failure_balances_base_owner_only(self):
        opened=SOURCE.split("static suite_scenet_result open_internal(",1)[1].split(
            "suite_scenet_result suite_scenet_ps5_open(void)",1
        )[0]
        failed=opened.split("if (g_net.pool_id < 0)",1)[1].split(
            "return SUITE_SCENET_OK",1
        )[0]
        self.assertIn("suite_net_release(&g_net.owner)",failed)
        self.assertNotIn("pool_destroy",failed)

    def test_terminal_close_failures_are_latched_without_retry(self):
        self.assertIn("suite_scenet_result close_failure;",SOURCE)
        close=SOURCE.split("suite_scenet_result suite_scenet_ps5_close(",1)[1]
        prior=close.index("if (g_net.close_failure != SUITE_SCENET_OK)")
        destroy=close.index("g_net.pool_destroy(g_net.pool_id)")
        release=close.index("suite_net_release(&g_net.owner)")
        self.assertLess(prior,destroy)
        self.assertLess(destroy,release)
        self.assertIn(
            "g_net.close_failure = SUITE_SCENET_POOL_FAILED",
            close,
        )
        self.assertIn(
            "g_net.close_failure = SUITE_SCENET_TERM_FAILED",
            close,
        )
        opened=SOURCE.split("static suite_scenet_result open_internal(",1)[1].split(
            "suite_scenet_result suite_scenet_ps5_open(void)",1
        )[0]
        pool_rollback=opened.split("if (g_net.pool_id < 0)",1)[1].split(
            "return SUITE_SCENET_OK",1
        )[0]
        self.assertIn(
            "g_net.close_failure = SUITE_SCENET_TERM_FAILED",
            pool_rollback,
        )
        self.assertIn(
            "g_net.close_failure = SUITE_SCENET_BAD_STATE",
            close,
        )

    def test_deferred_client_ownership_is_not_latched_as_terminal(self):
        close=SOURCE.split("suite_scenet_result suite_scenet_ps5_close(",1)[1]
        deferred=close.split("if (client_total() != 0)",1)[1].split(
            "if (g_net.pool_id >= 0)",1
        )[0]
        self.assertIn("return SUITE_SCENET_DEFERRED",deferred)
        self.assertNotIn("close_failure =",deferred)

    def test_client_total_cannot_wrap(self):
        self.assertIn("static uint64_t client_total(void)", SOURCE)
        self.assertIn(
            "total += (uint64_t)g_net.client_leases[i]",
            SOURCE,
        )
        self.assertIn(
            "return total > UINT32_MAX ? UINT32_MAX : (uint32_t)total;",
            SOURCE,
        )

    def test_shared_owner_exposes_exact_raw_lifecycle_qualification(self):
        self.assertIn("int suite_scenet_ps5_init_raw(int *raw_out)", SOURCE)
        self.assertIn("suite_scenet_ps5_require_term_raw(", SOURCE)
        self.assertIn("term_expected_known", SOURCE)
        self.assertIn("g->term_raw != g->term_expected_raw", SOURCE)
        header = HEADER
        self.assertIn("suite_scenet_ps5_init_raw", header)
        self.assertIn("suite_scenet_ps5_require_term_raw", header)

    def test_exact_init_is_checked_after_owner_claim_before_pool_creation(self):
        opened=SOURCE.split("static suite_scenet_result open_internal(",1)[1].split(
            "suite_scenet_result suite_scenet_ps5_open(void)",1
        )[0]
        owner_init=SOURCE.split("static int owner_init(",1)[1].split(
            "static int owner_term(",1
        )[0]
        self.assertNotIn("init_expected_raw", owner_init)
        acquire=opened.index("suite_net_acquire(&g_net.owner)")
        exact_check=opened.index(
            "if (exact_lifecycle && g_net.init_raw != expected_init_raw)"
        )
        rollback=opened.index("suite_net_release(&g_net.owner)", exact_check)
        pool_create=opened.index(
            'g_net.pool_create("nanosuite", SUITE_SCENET_POOL_BYTES, 0)'
        )
        self.assertLess(acquire,exact_check)
        self.assertLess(exact_check,rollback)
        self.assertLess(rollback,pool_create)
        mismatch=opened[exact_check:pool_create]
        self.assertIn("return SUITE_SCENET_INIT_FAILED", mismatch)
        self.assertIn(
            "g_net.close_failure = SUITE_SCENET_TERM_FAILED",
            mismatch,
        )
        self.assertIn("suite_scenet_ps5_open_exact(", HEADER)

    def test_terminal_failure_blocks_later_raw_qualification(self):
        init_raw=SOURCE.split("int suite_scenet_ps5_init_raw(",1)[1].split(
            "suite_scenet_result suite_scenet_ps5_require_term_raw(",1
        )[0]
        require=SOURCE.split(
            "suite_scenet_result suite_scenet_ps5_require_term_raw(",1
        )[1].split("suite_scenet_result suite_scenet_ps5_close(",1)[0]
        self.assertIn(
            "g_net.close_failure != SUITE_SCENET_OK",
            init_raw,
        )
        self.assertIn(
            "g_net.close_failure != SUITE_SCENET_OK",
            require,
        )

if __name__=="__main__":
    unittest.main()
