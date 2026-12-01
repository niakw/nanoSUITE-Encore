#include "suite_lifecycle.h"

#include <string.h>

static suite_component_result call_prepare(const suite_component_ops *ops) {
    return ops->prepare ? ops->prepare(ops->ctx) : SUITE_COMPONENT_OK;
}

static suite_component_result call_start(const suite_component_ops *ops) {
    return ops->start ? ops->start(ops->ctx) : SUITE_COMPONENT_OK;
}

static suite_component_result call_verify(const suite_component_ops *ops) {
    return ops->verify ? ops->verify(ops->ctx) : SUITE_COMPONENT_OK;
}

static suite_component_result call_tick(const suite_component_ops *ops) {
    return ops->tick ? ops->tick(ops->ctx) : SUITE_COMPONENT_OK;
}

static suite_component_result call_stop(const suite_component_ops *ops) {
    return ops->stop ? ops->stop(ops->ctx) : SUITE_COMPONENT_OK;
}

void suite_runtime_init(
    suite_runtime *runtime,
    const suite_component_ops *network,
    const suite_component_ops *firewall,
    const suite_component_ops *dns,
    int dns_enabled) {
    if (!runtime) return;
    memset(runtime, 0, sizeof(*runtime));
    if (network) runtime->network = *network;
    if (firewall) runtime->firewall = *firewall;
    if (dns) runtime->dns = *dns;
    runtime->dns_enabled = dns_enabled ? 1u : 0u;
    runtime->state = SUITE_STATE_STOPPED;
}

static suite_result fail_network_start(
    suite_runtime *runtime,
    suite_component_result failure) {
    runtime->state = failure == SUITE_COMPONENT_COMPROMISED
        ? SUITE_STATE_COMPROMISED_FIREWALL
        : SUITE_STATE_STOPPED;
    return failure == SUITE_COMPONENT_COMPROMISED
        ? SUITE_RESULT_COMPROMISED
        : SUITE_RESULT_NETWORK_FAILED;
}

static suite_result fail_firewall_start(
    suite_runtime *runtime,
    suite_component_result failure) {
    /*
     * A compromised firewall may own native state. Do not close the shared
     * network context underneath it; the firewall adapter must retain enough
     * authority to perform a later explicit, verified stop.
     */
    if (failure == SUITE_COMPONENT_COMPROMISED) {
        runtime->state = SUITE_STATE_COMPROMISED_FIREWALL;
        return SUITE_RESULT_COMPROMISED;
    }

    if (runtime->network_active) {
        suite_component_result stopped = call_stop(&runtime->network);
        if (stopped == SUITE_COMPONENT_OK) runtime->network_active = 0;
    }
    runtime->state = SUITE_STATE_STOPPED;
    return SUITE_RESULT_FIREWALL_FAILED;
}

static suite_result start_dns_only(suite_runtime *runtime) {
    suite_component_result r;

    runtime->state = SUITE_STATE_STARTING_DNS;

    r = call_prepare(&runtime->dns);
    if (r != SUITE_COMPONENT_OK) {
        runtime->state = SUITE_STATE_DEGRADED_DNS;
        return SUITE_RESULT_DEGRADED_DNS;
    }

    r = call_start(&runtime->dns);
    if (r != SUITE_COMPONENT_OK) {
        runtime->state = SUITE_STATE_DEGRADED_DNS;
        return SUITE_RESULT_DEGRADED_DNS;
    }
    runtime->dns_active = 1;

    r = call_verify(&runtime->dns);
    if (r != SUITE_COMPONENT_OK) {
        /*
         * DNS degradation must not tear down the already-verified firewall.
         * The adapter remains responsible for any DNS-local cleanup/retry.
         */
        runtime->state = SUITE_STATE_DEGRADED_DNS;
        return SUITE_RESULT_DEGRADED_DNS;
    }

    runtime->state = SUITE_STATE_VERIFIED;
    return SUITE_RESULT_OK;
}

suite_result suite_runtime_start(suite_runtime *runtime) {
    suite_component_result r;

    if (!runtime) return SUITE_RESULT_COMPROMISED;
    if (runtime->network_active || runtime->firewall_active ||
        runtime->dns_active || runtime->state != SUITE_STATE_STOPPED)
        return SUITE_RESULT_COMPROMISED;

    runtime->stop_requested = 0;
    runtime->generation++;

    runtime->state = SUITE_STATE_STARTING_NETWORK;
    r = call_prepare(&runtime->network);
    if (r != SUITE_COMPONENT_OK) return fail_network_start(runtime, r);

    r = call_start(&runtime->network);
    if (r != SUITE_COMPONENT_OK) return fail_network_start(runtime, r);
    runtime->network_active = 1;

    r = call_verify(&runtime->network);
    if (r != SUITE_COMPONENT_OK) return fail_firewall_start(runtime, r);

    runtime->state = SUITE_STATE_STARTING_FIREWALL;
    r = call_prepare(&runtime->firewall);
    if (r != SUITE_COMPONENT_OK) return fail_firewall_start(runtime, r);

    r = call_start(&runtime->firewall);
    if (r != SUITE_COMPONENT_OK) return fail_firewall_start(runtime, r);
    runtime->firewall_active = 1;

    r = call_verify(&runtime->firewall);
    if (r != SUITE_COMPONENT_OK) {
        if (r == SUITE_COMPONENT_COMPROMISED) {
            runtime->state = SUITE_STATE_COMPROMISED_FIREWALL;
            return SUITE_RESULT_COMPROMISED;
        }
        /*
         * The adapter is allowed to report FAILED_CLEAN only when it has
         * already proven that no firewall recovery obligation remains.
         */
        runtime->firewall_active = 0;
        return fail_firewall_start(runtime, r);
    }

    if (!runtime->dns_enabled) {
        runtime->state = SUITE_STATE_VERIFIED;
        return SUITE_RESULT_OK;
    }

    return start_dns_only(runtime);
}

suite_result suite_runtime_tick(suite_runtime *runtime) {
    suite_component_result r;

    if (!runtime) return SUITE_RESULT_COMPROMISED;
    if (runtime->state == SUITE_STATE_STOPPED) return SUITE_RESULT_STOPPED;
    if (runtime->state == SUITE_STATE_COMPROMISED_FIREWALL)
        return SUITE_RESULT_COMPROMISED;

    if (runtime->firewall_active) {
        r = call_tick(&runtime->firewall);
        if (r != SUITE_COMPONENT_OK) {
            runtime->state = SUITE_STATE_COMPROMISED_FIREWALL;
            return SUITE_RESULT_COMPROMISED;
        }
        r = call_verify(&runtime->firewall);
        if (r != SUITE_COMPONENT_OK) {
            runtime->state = SUITE_STATE_COMPROMISED_FIREWALL;
            return SUITE_RESULT_COMPROMISED;
        }
    }

    if (runtime->dns_enabled && runtime->dns_active) {
        r = call_tick(&runtime->dns);
        if (r != SUITE_COMPONENT_OK || call_verify(&runtime->dns) != SUITE_COMPONENT_OK) {
            runtime->state = SUITE_STATE_DEGRADED_DNS;
            return SUITE_RESULT_DEGRADED_DNS;
        }
    }

    if (runtime->dns_enabled && !runtime->dns_active) {
        runtime->state = SUITE_STATE_DEGRADED_DNS;
        return SUITE_RESULT_DEGRADED_DNS;
    }

    runtime->state = SUITE_STATE_VERIFIED;
    return SUITE_RESULT_OK;
}

suite_result suite_runtime_retry_dns(suite_runtime *runtime) {
    if (!runtime) return SUITE_RESULT_COMPROMISED;
    if (!runtime->dns_enabled) return SUITE_RESULT_OK;
    if (!runtime->network_active || !runtime->firewall_active)
        return SUITE_RESULT_FIREWALL_FAILED;
    if (runtime->state == SUITE_STATE_COMPROMISED_FIREWALL)
        return SUITE_RESULT_COMPROMISED;
    if (runtime->dns_active)
        return call_verify(&runtime->dns) == SUITE_COMPONENT_OK
            ? SUITE_RESULT_OK
            : SUITE_RESULT_DEGRADED_DNS;
    return start_dns_only(runtime);
}

suite_result suite_runtime_stop(suite_runtime *runtime) {
    suite_component_result r;
    int compromised = 0;

    if (!runtime) return SUITE_RESULT_COMPROMISED;
    runtime->stop_requested = 1;
    runtime->state = SUITE_STATE_STOPPING;

    /*
     * DNS drains before firewall restoration so no new upstream DNS work is
     * created while routes and packet hooks are being returned to baseline.
     */
    if (runtime->dns_active) {
        r = call_stop(&runtime->dns);
        if (r == SUITE_COMPONENT_OK) runtime->dns_active = 0;
        else compromised = 1;
    }

    if (runtime->firewall_active) {
        r = call_stop(&runtime->firewall);
        if (r == SUITE_COMPONENT_OK) runtime->firewall_active = 0;
        else compromised = 1;
    }

    /*
     * Never tear down the shared network service while a component still
     * owns unverified native state.
     */
    if (!runtime->dns_active && !runtime->firewall_active &&
        runtime->network_active) {
        r = call_stop(&runtime->network);
        if (r == SUITE_COMPONENT_OK) runtime->network_active = 0;
        else compromised = 1;
    }

    if (compromised || runtime->dns_active ||
        runtime->firewall_active || runtime->network_active) {
        runtime->state = SUITE_STATE_COMPROMISED_FIREWALL;
        return SUITE_RESULT_COMPROMISED;
    }

    runtime->state = SUITE_STATE_STOPPED;
    return SUITE_RESULT_STOPPED;
}

const char *suite_state_name(suite_state state) {
    switch (state) {
    case SUITE_STATE_STOPPED: return "STOPPED";
    case SUITE_STATE_STARTING_NETWORK: return "STARTING_NETWORK";
    case SUITE_STATE_STARTING_FIREWALL: return "STARTING_FIREWALL";
    case SUITE_STATE_STARTING_DNS: return "STARTING_DNS";
    case SUITE_STATE_VERIFIED: return "VERIFIED";
    case SUITE_STATE_DEGRADED_DNS: return "DEGRADED_DNS";
    case SUITE_STATE_COMPROMISED_FIREWALL: return "COMPROMISED_FIREWALL";
    case SUITE_STATE_STOPPING: return "STOPPING";
    default: return "UNKNOWN";
    }
}

const char *suite_result_name(suite_result result) {
    switch (result) {
    case SUITE_RESULT_OK: return "OK";
    case SUITE_RESULT_DEGRADED_DNS: return "DEGRADED_DNS";
    case SUITE_RESULT_NETWORK_FAILED: return "NETWORK_FAILED";
    case SUITE_RESULT_FIREWALL_FAILED: return "FIREWALL_FAILED";
    case SUITE_RESULT_DNS_FAILED: return "DNS_FAILED";
    case SUITE_RESULT_COMPROMISED: return "COMPROMISED";
    case SUITE_RESULT_STOPPED: return "STOPPED";
    default: return "UNKNOWN";
    }
}
