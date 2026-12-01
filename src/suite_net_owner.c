#include "suite_net_owner.h"

#include <string.h>

void suite_net_owner_init(
    suite_net_owner *owner,
    suite_net_init_fn init_fn,
    suite_net_term_fn term_fn,
    void *ctx) {
    if (!owner) return;
    memset(owner, 0, sizeof(*owner));
    owner->init = init_fn;
    owner->term = term_fn;
    owner->ctx = ctx;
}

suite_net_result suite_net_acquire(suite_net_owner *owner) {
    if (!owner || !owner->init || !owner->term) return SUITE_NET_BAD_STATE;
    if (owner->term_failed) return SUITE_NET_BAD_STATE;

    if (!owner->initialized) {
        if (owner->init(owner->ctx) != 0)
            return SUITE_NET_INIT_FAILED;
        owner->initialized = 1;
    }

    if (owner->leases == UINT32_MAX) return SUITE_NET_BAD_STATE;
    owner->leases++;
    return owner->leases == 1 ? SUITE_NET_OK : SUITE_NET_ALREADY_ACTIVE;
}

suite_net_result suite_net_release(suite_net_owner *owner) {
    if (!owner || !owner->initialized || owner->leases == 0)
        return SUITE_NET_BAD_STATE;

    owner->leases--;
    if (owner->leases != 0 || owner->recovery_obligations != 0)
        return SUITE_NET_DEFERRED;

    return suite_net_finalize(owner);
}

suite_net_result suite_net_hold_recovery(suite_net_owner *owner) {
    if (!owner || !owner->initialized || owner->term_failed)
        return SUITE_NET_BAD_STATE;
    if (owner->recovery_obligations == UINT32_MAX)
        return SUITE_NET_BAD_STATE;

    owner->recovery_obligations++;
    return SUITE_NET_OK;
}

suite_net_result suite_net_release_recovery(suite_net_owner *owner) {
    if (!owner || !owner->initialized || owner->recovery_obligations == 0)
        return SUITE_NET_BAD_STATE;

    owner->recovery_obligations--;
    if (owner->recovery_obligations != 0 || owner->leases != 0)
        return SUITE_NET_DEFERRED;

    return suite_net_finalize(owner);
}

suite_net_result suite_net_finalize(suite_net_owner *owner) {
    if (!owner || !owner->init || !owner->term) return SUITE_NET_BAD_STATE;
    if (!owner->initialized) return SUITE_NET_OK;
    if (owner->term_failed) return SUITE_NET_TERM_FAILED;
    if (owner->leases != 0 || owner->recovery_obligations != 0)
        return SUITE_NET_DEFERRED;

    if (owner->term(owner->ctx) != 0) {
        owner->term_failed = 1;
        return SUITE_NET_TERM_FAILED;
    }

    owner->initialized = 0;
    owner->term_failed = 0;
    return SUITE_NET_OK;
}

const char *suite_net_result_name(suite_net_result result) {
    switch (result) {
    case SUITE_NET_OK: return "OK";
    case SUITE_NET_ALREADY_ACTIVE: return "ALREADY_ACTIVE";
    case SUITE_NET_DEFERRED: return "DEFERRED";
    case SUITE_NET_INIT_FAILED: return "INIT_FAILED";
    case SUITE_NET_TERM_FAILED: return "TERM_FAILED";
    case SUITE_NET_BAD_STATE: return "BAD_STATE";
    default: return "UNKNOWN";
    }
}
