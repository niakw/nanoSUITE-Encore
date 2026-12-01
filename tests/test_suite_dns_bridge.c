#define _POSIX_C_SOURCE 200809L
#include "../src/suite_dns_bridge.h"

#include <assert.h>
#include <stdio.h>

int main(void) {
    suite_dns_bridge bridge;
    suite_dns_status status;

    suite_dns_bridge_init(
        &bridge,
        "/tmp/nanosuite-bridge-missing-profile.ini",
        0);

    assert(suite_dns_bridge_start(&bridge) == 0);
    assert(bridge.started);
    assert(suite_dns_bridge_status(&bridge, &status) == 0);
    assert(status.worker_alive);
    assert(status.ipv4_listener_active);
    assert(status.bound_port4 != 0);
    assert(status.config_fallback);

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

    suite_dns_bridge_init(
        &bridge,
        "/tmp/nanosuite-bridge-never-created.ini",
        0);
    bridge.compromised = 1;
    assert(suite_dns_bridge_stop(&bridge) == 0);

    puts("dns bridge tests: OK");
    return 0;
}
