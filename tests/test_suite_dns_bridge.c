#define _POSIX_C_SOURCE 200809L
#include "../src/suite_dns_bridge.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(void) {
    suite_dns_bridge bridge;
    suite_dns_status status;
    const char *profile = "/tmp/nanosuite-bridge-profile.ini";

    (void)unlink(profile);
    FILE *fp = fopen(profile, "wb");
    assert(fp);
    assert(fputs(
        "[general]\n"
        "bind=127.0.0.1\n"
        "bind6=off\n"
        "[upstream]\n"
        "server=76.76.2.0\n"
        "timeout_ms=100\n",
        fp) >= 0);
    assert(fclose(fp) == 0);

    suite_dns_bridge_init(&bridge, profile, 0);

    assert(suite_dns_bridge_start(&bridge) == 0);
    assert(bridge.started);
    assert(suite_dns_bridge_status(&bridge, &status) == 0);
    assert(status.state == SUITE_DNS_VERIFIED);
    assert(status.worker_alive);
    assert(status.ipv4_listener_active);
    assert(status.bound_port4 != 0);
    assert(!status.config_fallback);

    assert(suite_dns_bridge_tick(&bridge) == 0);

    /*
     * Historical runtime compromise must not masquerade as teardown failure.
     * Once stop/join + destroy are clean, Firewall restoration may continue.
     */
    bridge.compromised = 1;
    assert(suite_dns_bridge_stop(&bridge) == 0);
    assert(bridge.engine == NULL);
    assert(!bridge.started);
    assert(!bridge.prepared);
    (void)unlink(profile);

    /*
     * Missing profile keeps the compiled mandatory policy online, but it is
     * DEGRADED/RETRYABLE rather than falsely VERIFIED.
     */
    suite_dns_bridge_init(
        &bridge,
        "/tmp/nanosuite-bridge-missing-profile.ini",
        0);
    assert(suite_dns_bridge_start(&bridge) == 1);
    assert(bridge.started);
    assert(suite_dns_bridge_status(&bridge, &status) == 0);
    assert(status.state == SUITE_DNS_DEGRADED);
    assert(status.worker_alive);
    assert(status.ipv4_listener_active);
    assert(status.config_fallback);
    assert(suite_dns_bridge_tick(&bridge) == 1);
    assert(suite_dns_bridge_stop(&bridge) == 0);

    suite_dns_bridge_init(
        &bridge,
        "/tmp/nanosuite-bridge-never-created.ini",
        0);
    bridge.compromised = 1;
    assert(suite_dns_bridge_stop(&bridge) == 0);

    /*
     * Engine construction failure (for example an invalid overlong profile
     * path or allocation failure) is retryable, but must be rate-limited.
     */
    char overlong_profile[300];
    memset(overlong_profile, 'x', sizeof(overlong_profile) - 1u);
    overlong_profile[sizeof(overlong_profile) - 1u] = '\0';
    suite_dns_bridge_init(&bridge, overlong_profile, 0);
    assert(suite_dns_bridge_start(&bridge) == 1);
    assert(bridge.engine == NULL);
    assert(bridge.next_retry_ms != 0);
    assert(suite_dns_bridge_tick(&bridge) == 1);
    assert(bridge.engine == NULL);
    assert(suite_dns_bridge_stop(&bridge) == 0);

    puts("dns bridge tests: OK");
    return 0;
}
