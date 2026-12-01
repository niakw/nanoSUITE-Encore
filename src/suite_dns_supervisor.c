#include "suite_dns_supervisor.h"

#include <string.h>

static suite_scenet_result default_acquire(suite_scenet_client client) {
    return suite_scenet_ps5_client_acquire(client);
}

static suite_scenet_result default_release(suite_scenet_client client) {
    return suite_scenet_ps5_client_release(client);
}

static int ensure_lease(suite_dns_supervisor *supervisor) {
    if (!supervisor) return -1;
    if (supervisor->compromised) return -1;
    if (supervisor->lease_active) return 0;

    supervisor->last_lease_result =
        supervisor->lease_ops.acquire(SUITE_SCENET_CLIENT_DNS);
    if (supervisor->last_lease_result != SUITE_SCENET_OK) {
        /*
         * The integrated client-acquire contract only succeeds from a
         * consistent base owner. A refusal therefore means ownership is
         * ambiguous, not a transient DNS transport condition. Latch it.
         */
        supervisor->compromised = 1;
        return -1;
    }

    supervisor->lease_active = 1;
    return 0;
}

void suite_dns_supervisor_init(
    suite_dns_supervisor *supervisor,
    const char *profile_path,
    uint16_t port,
    int enabled,
    int privileged,
    const suite_dns_lease_ops *lease_ops) {
    if (!supervisor) return;

    memset(supervisor, 0, sizeof(*supervisor));
    supervisor->enabled = enabled != 0;
    supervisor->privileged = privileged != 0;
    supervisor->last_result = supervisor->enabled ? 1 : 0;
    supervisor->last_lease_result = SUITE_SCENET_OK;

    if (lease_ops && lease_ops->acquire && lease_ops->release) {
        supervisor->lease_ops = *lease_ops;
    } else {
        supervisor->lease_ops.acquire = default_acquire;
        supervisor->lease_ops.release = default_release;
    }

    suite_dns_bridge_init(&supervisor->bridge, profile_path, port);
}

int suite_dns_supervisor_start(suite_dns_supervisor *supervisor) {
    int lease_rc;
    int rc;

    if (!supervisor) return -1;
    if (!supervisor->enabled) {
        supervisor->last_result = 0;
        return 0;
    }
    if (!supervisor->privileged) {
        supervisor->last_result = 1;
        return 1;
    }

    lease_rc = ensure_lease(supervisor);
    if (lease_rc != 0) {
        supervisor->last_result = -1;
        return -1;
    }

    rc = suite_dns_bridge_start(&supervisor->bridge);
    supervisor->last_result = rc;
    return rc;
}

int suite_dns_supervisor_tick(suite_dns_supervisor *supervisor) {
    int lease_rc;
    int rc;

    if (!supervisor) return -1;
    if (!supervisor->enabled) {
        supervisor->last_result = 0;
        return 0;
    }
    if (!supervisor->privileged) {
        supervisor->last_result = 1;
        return 1;
    }

    lease_rc = ensure_lease(supervisor);
    if (lease_rc != 0) {
        supervisor->last_result = -1;
        return -1;
    }

    rc = suite_dns_bridge_tick(&supervisor->bridge);
    supervisor->last_result = rc;
    return rc;
}

int suite_dns_supervisor_stop(suite_dns_supervisor *supervisor) {
    if (!supervisor) return -1;

    supervisor->stop_failure = SUITE_DNS_STOP_NONE;
    if (suite_dns_bridge_stop(&supervisor->bridge) != 0) {
        supervisor->compromised = 1;
        supervisor->stop_failure = SUITE_DNS_STOP_BRIDGE_FAILED;
        supervisor->last_result = -1;
        return -1;
    }

    /*
     * Once ownership/teardown became ambiguous, do not attempt to self-heal
     * by mutating the shared lease graph again. Preserve the last proven
     * native state for the outer fail-closed shutdown path.
     */
    if (supervisor->compromised) {
        supervisor->stop_failure = SUITE_DNS_STOP_LEASE_FAILED;
        supervisor->last_result = -1;
        return -1;
    }

    if (supervisor->lease_active) {
        supervisor->last_lease_result =
            supervisor->lease_ops.release(SUITE_SCENET_CLIENT_DNS);
        if (supervisor->last_lease_result != SUITE_SCENET_OK) {
            supervisor->compromised = 1;
            supervisor->stop_failure = SUITE_DNS_STOP_LEASE_FAILED;
            supervisor->last_result = -1;
            return -1;
        }
        supervisor->lease_active = 0;
    }

    supervisor->last_result = supervisor->enabled ? 1 : 0;
    return 0;
}

int suite_dns_supervisor_status(
    suite_dns_supervisor *supervisor,
    suite_dns_status *status) {
    if (!supervisor || !status) return -1;
    return suite_dns_bridge_status(&supervisor->bridge, status);
}

const char *suite_dns_stop_failure_name(suite_dns_stop_failure failure) {
    switch (failure) {
    case SUITE_DNS_STOP_NONE: return "NONE";
    case SUITE_DNS_STOP_BRIDGE_FAILED: return "BRIDGE_FAILED";
    case SUITE_DNS_STOP_LEASE_FAILED: return "LEASE_FAILED";
    default: return "UNKNOWN";
    }
}
