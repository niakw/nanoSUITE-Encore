#!/usr/bin/env python3
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "src" / "dns_engine.c").read_text(encoding="utf-8")
CONFIG = (ROOT / "src" / "dns_config.c").read_text(encoding="utf-8")
CONFIG_H = (ROOT / "src" / "dns_config.h").read_text(encoding="utf-8")


class DnsEngineLifecycleContract(unittest.TestCase):
    def test_worker_io_is_nonblocking_and_resolver_free(self):
        self.assertIn("#define POLL_SLICE_MS 100", SOURCE)
        self.assertIn("flags | O_NONBLOCK", SOURCE)
        self.assertGreaterEqual(SOURCE.count("set_nonblocking(fd)"), 3)
        self.assertNotIn("getaddrinfo(", SOURCE)

    def test_worker_checks_stop_in_poll_and_upstream_paths(self):
        self.assertGreaterEqual(
            SOURCE.count(
                "atomic_load_explicit(&e->worker_stop, memory_order_acquire)"
            ),
            3,
        )
        self.assertIn(
            "while (!atomic_load_explicit(&e->worker_stop, memory_order_acquire))",
            SOURCE,
        )

    def test_stop_signals_then_joins_before_socket_cleanup(self):
        stop = SOURCE.split(
            "static suite_component_result dns_stop(void *ctx)", 1
        )[1].split("int suite_dns_engine_create(", 1)[0]
        signal = stop.index(
            "atomic_store_explicit(&e->worker_stop, 1, memory_order_release)"
        )
        join = stop.index("pthread_join(e->worker, NULL)")
        clear_created = stop.index("e->worker_created = 0")
        sockets = stop.index("close_runtime_sockets(e)")
        self.assertLess(signal, join)
        self.assertLess(join, clear_created)
        self.assertLess(clear_created, sockets)
        self.assertIn(
            "if (pthread_join(e->worker, NULL) != 0)\n"
            "            return SUITE_COMPONENT_COMPROMISED;",
            stop,
        )

    def test_mutex_destroy_result_is_not_ignored(self):
        destroy = SOURCE.split("int suite_dns_engine_destroy(", 1)[1]
        self.assertNotIn("(void)pthread_mutex_destroy", destroy)
        self.assertIn(
            "if (pthread_mutex_destroy(&(*engine)->listener_lock) != 0)",
            destroy,
        )

    def test_integrated_dns_never_owns_a_second_log_file(self):
        self.assertNotIn("log_path", CONFIG_H)
        log_key = CONFIG.split('if (!strcasecmp(key, "log")) {', 1)[1].split(
            '} else if (!strcasecmp(key, "debug")) {', 1
        )[0]
        self.assertIn("never opens a second file", log_key)
        self.assertNotIn("open(", log_key)
        self.assertNotIn("fopen(", log_key)
        self.assertNotIn("freopen(", SOURCE)
        self.assertNotIn("fopen(", SOURCE)


if __name__ == "__main__":
    unittest.main()
