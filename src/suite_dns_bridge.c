#define _POSIX_C_SOURCE 200809L
#include "suite_dns_bridge.h"
#include "dns_config.h"

#include <string.h>
#include <time.h>

#define DNS_RETRY_MS 5000u

static uint64_t now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

void suite_dns_bridge_init(
    suite_dns_bridge *bridge,
    const char *profile_path,
    uint16_t port) {
    if (!bridge) return;
    memset(bridge, 0, sizeof(*bridge));
    bridge->profile_path = profile_path;
    bridge->port = port;
}

static int configured_profile_is_ready(const suite_dns_bridge *bridge) {
    suite_dns_config candidate;
    int rc;

    if (!bridge || !bridge->profile_path) return 0;
    memset(&candidate, 0, sizeof(candidate));
    rc = suite_dns_config_load_runtime_profile(
        &candidate, bridge->profile_path);
    if (rc == 0)
        suite_dns_config_release(&candidate);
    return rc == 0;
}

static int ensure_engine(suite_dns_bridge *bridge) {
    if (bridge->engine) return 0;

    if (suite_dns_engine_create(
            &bridge->engine,
            bridge->profile_path,
            bridge->port) != 0)
        return -1;

    bridge->ops = suite_dns_engine_component_ops(bridge->engine);
    return 0;
}

static int prepare_if_needed(suite_dns_bridge *bridge) {
    suite_component_result rc;

    if (bridge->prepared) return 0;
    if (ensure_engine(bridge) != 0) {
        bridge->next_retry_ms = now_ms() + DNS_RETRY_MS;
        return 1;
    }

    rc = bridge->ops.prepare(bridge->ops.ctx);
    if (rc == SUITE_COMPONENT_COMPROMISED) {
        bridge->compromised = 1;
        return -1;
    }
    if (rc != SUITE_COMPONENT_OK) {
        bridge->next_retry_ms = now_ms() + DNS_RETRY_MS;
        return 1;
    }

    bridge->prepared = 1;
    return 0;
}

int suite_dns_bridge_start(suite_dns_bridge *bridge) {
    suite_component_result rc;
    int prepared;

    if (!bridge || bridge->compromised) return -1;
    if (bridge->started) {
        rc = bridge->ops.verify(bridge->ops.ctx);
        if (rc == SUITE_COMPONENT_OK) return 0;
        if (rc == SUITE_COMPONENT_COMPROMISED) {
            bridge->compromised = 1;
            return -1;
        }
        bridge->next_retry_ms = now_ms() + DNS_RETRY_MS;
        return 1;
    }

    prepared = prepare_if_needed(bridge);
    if (prepared != 0) return prepared;

    rc = bridge->ops.start(bridge->ops.ctx);
    if (rc == SUITE_COMPONENT_COMPROMISED) {
        bridge->compromised = 1;
        return -1;
    }
    if (rc != SUITE_COMPONENT_OK) {
        bridge->next_retry_ms = now_ms() + DNS_RETRY_MS;
        return 1;
    }

    bridge->started = 1;
    rc = bridge->ops.verify(bridge->ops.ctx);
    if (rc == SUITE_COMPONENT_OK) return 0;
    if (rc == SUITE_COMPONENT_COMPROMISED) {
        bridge->compromised = 1;
        return -1;
    }

    bridge->next_retry_ms = now_ms() + DNS_RETRY_MS;
    return 1;
}

int suite_dns_bridge_tick(suite_dns_bridge *bridge) {
    suite_component_result rc;
    suite_dns_status status;
    uint64_t now;

    if (!bridge || bridge->compromised) return -1;

    now = now_ms();

    if (!bridge->started) {
        if (now < bridge->next_retry_ms) return 1;
        return suite_dns_bridge_start(bridge);
    }

    rc = bridge->ops.tick(bridge->ops.ctx);
    if (rc == SUITE_COMPONENT_OK) return 0;
    if (rc == SUITE_COMPONENT_COMPROMISED) {
        bridge->compromised = 1;
        return -1;
    }

    /*
     * A lost listener is retried by the worker itself. If the worker actually
     * exited, reap it cleanly and rebuild the DNS component on the next retry.
     *
     * A loaded compiled-policy fallback is intentionally different: it keeps
     * mandatory protection active, but cannot be VERIFIED because the
     * configured profile was not honored. Retry the full prepare/start cycle
     * every DNS_RETRY_MS so a repaired/replaced profile is picked up.
     */
    if (suite_dns_engine_get_status(bridge->engine, &status) == 0) {
        if (!status.worker_alive) {
            rc = bridge->ops.stop(bridge->ops.ctx);
            if (rc != SUITE_COMPONENT_OK) {
                bridge->compromised = 1;
                return -1;
            }
            bridge->started = 0;
            bridge->prepared = 0;
            bridge->next_retry_ms = now + DNS_RETRY_MS;
        } else if (status.config_fallback && now >= bridge->next_retry_ms) {
            /*
             * Keep the protective fallback listener continuously available
             * while the requested profile is still missing or invalid.
             * Only stop/rebind after a bounded preflight proves that the
             * configured profile is currently parseable.
             */
            bridge->next_retry_ms = now + DNS_RETRY_MS;
            if (!configured_profile_is_ready(bridge))
                return 1;

            rc = bridge->ops.stop(bridge->ops.ctx);
            if (rc != SUITE_COMPONENT_OK) {
                bridge->compromised = 1;
                return -1;
            }
            bridge->started = 0;
            bridge->prepared = 0;
            bridge->next_retry_ms = now;
            return suite_dns_bridge_start(bridge);
        }
    }

    return 1;
}

int suite_dns_bridge_stop(suite_dns_bridge *bridge) {
    suite_component_result rc;

    if (!bridge) return -1;
    /*
     * Runtime compromise is historical state, not teardown proof. If no
     * engine exists there is no DNS worker/socket state left to drain.
     */
    if (!bridge->engine) return 0;

    rc = bridge->ops.stop(bridge->ops.ctx);
    if (rc != SUITE_COMPONENT_OK) {
        bridge->compromised = 1;
        return -1;
    }

    bridge->started = 0;
    bridge->prepared = 0;

    if (suite_dns_engine_destroy(&bridge->engine) != 0) {
        bridge->compromised = 1;
        return -1;
    }

    memset(&bridge->ops, 0, sizeof(bridge->ops));

    /*
     * Only a failed stop/join or destroy makes teardown ambiguous. A prior
     * runtime COMPROMISED result must not retain Firewall/routes after DNS has
     * now been proven fully stopped and destroyed.
     */
    return 0;
}

int suite_dns_bridge_status(
    suite_dns_bridge *bridge,
    suite_dns_status *status) {
    if (!bridge || !status || !bridge->engine) return -1;
    return suite_dns_engine_get_status(bridge->engine, status);
}
