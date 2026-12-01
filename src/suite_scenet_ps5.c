#include "suite_scenet_ps5.h"
#include "suite_net_owner.h"

#include <dlfcn.h>
#include <stddef.h>
#include <string.h>

typedef int (*suite_scenet_init_fn)(void);
typedef int (*suite_scenet_term_fn)(void);
typedef int (*suite_scenet_pool_create_fn)(const char *name,int size,int flags);
typedef int (*suite_scenet_pool_destroy_fn)(int memid);

#define SUITE_SCENET_POOL_BYTES (64 * 1024)

typedef struct {
    void *module;
    suite_scenet_init_fn init;
    suite_scenet_term_fn term;
    suite_scenet_pool_create_fn pool_create;
    suite_scenet_pool_destroy_fn pool_destroy;
    suite_net_owner owner;

    int init_raw;
    int term_raw;
    int pool_id;

    uint32_t client_leases[SUITE_SCENET_CLIENT_COUNT];

    int init_expected_known;
    int32_t init_expected_raw;
    int term_expected_known;
    int32_t term_expected_raw;

    int opened;
    int base_lease;
    suite_scenet_result close_failure;
} suite_scenet_global;

static suite_scenet_global g_net;

static int owner_init(void *opaque) {
    suite_scenet_global *g = opaque;
    if (!g || !g->init) return -1;

    g->init_raw = g->init();
    if (g->init_raw < 0) return -1;
    /*
     * A non-negative native Init has happened and must be owned before any
     * exact raw-value qualification. Exact ABI rejection is handled by
     * open_internal(), which can then balance the successful Init with Term.
     */
    return 0;
}

static int owner_term(void *opaque) {
    suite_scenet_global *g = opaque;
    if (!g || !g->term) return -1;

    g->term_raw = g->term();
    if (g->term_raw < 0) return -1;
    if (g->term_expected_known &&
        g->term_raw != g->term_expected_raw)
        return -1;
    return 0;
}

static uint64_t client_total(void) {
    uint64_t total = 0;
    for (unsigned i = 0; i < SUITE_SCENET_CLIENT_COUNT; ++i)
        total += (uint64_t)g_net.client_leases[i];
    return total;
}

static int base_owner_consistent(void) {
    uint64_t expected = 1u;

    if (!g_net.opened || !g_net.base_lease ||
        g_net.close_failure != SUITE_SCENET_OK ||
        !g_net.owner.initialized || g_net.owner.term_failed)
        return 0;

    for (unsigned i = 0; i < SUITE_SCENET_CLIENT_COUNT; ++i) {
        expected += g_net.client_leases[i];
        if (expected > UINT32_MAX)
            return 0;
    }

    return g_net.owner.leases == (uint32_t)expected;
}

static suite_scenet_result open_internal(
    int exact_lifecycle,
    int32_t expected_init_raw,
    int32_t expected_term_raw) {
    suite_net_result rc;

    if (g_net.opened) return SUITE_SCENET_BAD_STATE;
    memset(&g_net, 0, sizeof(g_net));
    g_net.pool_id = -1;
    if (exact_lifecycle) {
        g_net.init_expected_known = 1;
        g_net.init_expected_raw = expected_init_raw;
        g_net.term_expected_known = 1;
        g_net.term_expected_raw = expected_term_raw;
    }

    g_net.module = dlopen("libSceNet.sprx", RTLD_LAZY | RTLD_LOCAL);
    if (!g_net.module) return SUITE_SCENET_UNAVAILABLE;

    g_net.init = (suite_scenet_init_fn)dlsym(g_net.module, "sceNetInit");
    g_net.term = (suite_scenet_term_fn)dlsym(g_net.module, "sceNetTerm");
    g_net.pool_create = (suite_scenet_pool_create_fn)dlsym(
        g_net.module, "sceNetPoolCreate");
    g_net.pool_destroy = (suite_scenet_pool_destroy_fn)dlsym(
        g_net.module, "sceNetPoolDestroy");
    if (!g_net.init || !g_net.term || !g_net.pool_create || !g_net.pool_destroy) {
        dlclose(g_net.module);
        memset(&g_net, 0, sizeof(g_net));
        return SUITE_SCENET_UNAVAILABLE;
    }

    suite_net_owner_init(&g_net.owner, owner_init, owner_term, &g_net);
    rc = suite_net_acquire(&g_net.owner);
    if (rc != SUITE_NET_OK) {
        suite_scenet_result result =
            rc == SUITE_NET_INIT_FAILED ?
                SUITE_SCENET_INIT_FAILED : SUITE_SCENET_UNAVAILABLE;
        dlclose(g_net.module);
        memset(&g_net, 0, sizeof(g_net));
        return result;
    }

    g_net.base_lease = 1;
    g_net.opened = 1;

    /*
     * Exact lifecycle users qualify the successful native Init only after
     * the owner has claimed it, but still before any shared pool/socket state
     * is created. A mismatch is therefore safely balanced with one Term.
     */
    if (exact_lifecycle && g_net.init_raw != expected_init_raw) {
        rc = suite_net_release(&g_net.owner);
        if (rc == SUITE_NET_OK) {
            g_net.base_lease = 0;
            dlclose(g_net.module);
            memset(&g_net, 0, sizeof(g_net));
            return SUITE_SCENET_INIT_FAILED;
        }
        g_net.close_failure = SUITE_SCENET_TERM_FAILED;
        return g_net.close_failure;
    }

    g_net.pool_id = g_net.pool_create("nanosuite", SUITE_SCENET_POOL_BYTES, 0);
    if (g_net.pool_id < 0) {
        rc = suite_net_release(&g_net.owner);
        if (rc == SUITE_NET_OK) {
            g_net.base_lease = 0;
            dlclose(g_net.module);
            memset(&g_net, 0, sizeof(g_net));
            return SUITE_SCENET_POOL_FAILED;
        }
        /* Term itself became ambiguous. Preserve and latch the loaded
         * context until process exit instead of pretending startup cleanup
         * completed or allowing a second cleanup attempt. */
        g_net.close_failure = SUITE_SCENET_TERM_FAILED;
        return g_net.close_failure;
    }

    return SUITE_SCENET_OK;
}

suite_scenet_result suite_scenet_ps5_open(void) {
    return open_internal(0, 0, 0);
}

suite_scenet_result suite_scenet_ps5_open_exact(
    int32_t expected_init_raw,
    int32_t expected_term_raw) {
    return open_internal(1, expected_init_raw, expected_term_raw);
}

suite_scenet_result suite_scenet_ps5_client_acquire(
    suite_scenet_client client) {
    suite_net_result rc;

    if (!g_net.opened || !g_net.base_lease ||
        client < 0 || client >= SUITE_SCENET_CLIENT_COUNT)
        return SUITE_SCENET_BAD_STATE;

    /*
     * Refuse before touching suite_net_owner if its aggregate count no longer
     * proves the base lease plus every client lease. This guarantees a client
     * call cannot accidentally become sceNetInit owner.
     */
    if (!base_owner_consistent())
        return SUITE_SCENET_BAD_STATE;

    if (g_net.client_leases[client] == UINT32_MAX)
        return SUITE_SCENET_BAD_STATE;

    rc = suite_net_acquire(&g_net.owner);
    /*
     * The suite base lease is already active. A client must therefore never
     * be the operation that initializes SceNet. SUITE_NET_OK here would mean
     * the owner's lease state diverged from g_net.base_lease/opened.
     */
    if (rc != SUITE_NET_ALREADY_ACTIVE)
        return SUITE_SCENET_BAD_STATE;

    g_net.client_leases[client]++;
    return SUITE_SCENET_OK;
}

suite_scenet_result suite_scenet_ps5_client_release(
    suite_scenet_client client) {
    suite_net_result rc;

    if (!g_net.opened ||
        client < 0 || client >= SUITE_SCENET_CLIENT_COUNT ||
        g_net.client_leases[client] == 0)
        return SUITE_SCENET_BAD_STATE;

    /*
     * Validate aggregate ownership before decrementing anything. If counts
     * diverged, preserve the native context rather than risk a client release
     * becoming the final sceNetTerm.
     */
    if (!base_owner_consistent())
        return SUITE_SCENET_BAD_STATE;

    rc = suite_net_release(&g_net.owner);
    /*
     * The base lease must still exist, so releasing a client is never allowed
     * to perform the final sceNetTerm. SUITE_NET_OK would prove ownership
     * accounting is inconsistent; fail closed and keep the client marker.
     */
    if (rc != SUITE_NET_DEFERRED)
        return SUITE_SCENET_BAD_STATE;

    g_net.client_leases[client]--;
    return SUITE_SCENET_OK;
}

int suite_scenet_ps5_init_raw(int *raw_out) {
    if (!g_net.opened || !raw_out ||
        g_net.close_failure != SUITE_SCENET_OK)
        return -1;
    *raw_out = g_net.init_raw;
    return 0;
}

suite_scenet_result suite_scenet_ps5_require_term_raw(
    int32_t expected_raw) {
    if (!g_net.opened || g_net.close_failure != SUITE_SCENET_OK)
        return SUITE_SCENET_BAD_STATE;

    if (g_net.term_expected_known &&
        g_net.term_expected_raw != expected_raw)
        return SUITE_SCENET_BAD_STATE;

    g_net.term_expected_known = 1;
    g_net.term_expected_raw = expected_raw;
    return SUITE_SCENET_OK;
}

suite_scenet_result suite_scenet_ps5_close(int *term_raw_out) {
    suite_net_result rc;

    if (term_raw_out) *term_raw_out = 0;
    if (!g_net.opened || !g_net.base_lease)
        return SUITE_SCENET_BAD_STATE;

    /*
     * Pool destruction, final Term and aggregate-owner mismatches are
     * one-way failures. Never retry a cleanup whose native result became
     * ambiguous earlier in this process.
     */
    if (g_net.close_failure != SUITE_SCENET_OK)
        return g_net.close_failure;

    /*
     * Never destroy the shared pool from a state whose aggregate owner count
     * no longer matches the base lease plus all component leases.
     */
    if (!base_owner_consistent()) {
        g_net.close_failure = SUITE_SCENET_BAD_STATE;
        return g_net.close_failure;
    }

    /*
     * Do not release the base lease while a backend retained its lease after
     * refusing an unsafe close. This preserves the exact in-process native
     * recovery context just like the standalone Firewall.
     */
    if (client_total() != 0)
        return SUITE_SCENET_DEFERRED;

    /* nanoDNS 13.60 requires a SceNet socket pool. Destroy it only after
     * every client lease is gone and before the one real sceNetTerm. */
    if (g_net.pool_id >= 0) {
        if (!g_net.pool_destroy || g_net.pool_destroy(g_net.pool_id) != 0) {
            g_net.close_failure = SUITE_SCENET_POOL_FAILED;
            return g_net.close_failure;
        }
        g_net.pool_id = -1;
    }

    rc = suite_net_release(&g_net.owner);
    if (rc == SUITE_NET_TERM_FAILED) {
        if (term_raw_out) *term_raw_out = g_net.term_raw;
        g_net.close_failure = SUITE_SCENET_TERM_FAILED;
        return g_net.close_failure;
    }
    if (rc != SUITE_NET_OK) {
        g_net.close_failure = SUITE_SCENET_BAD_STATE;
        return g_net.close_failure;
    }

    g_net.base_lease = 0;
    if (term_raw_out) *term_raw_out = g_net.term_raw;

    if (g_net.module) dlclose(g_net.module);
    memset(&g_net, 0, sizeof(g_net));
    return SUITE_SCENET_OK;
}

uint32_t suite_scenet_ps5_active_clients(void) {
    uint64_t total = client_total();
    return total > UINT32_MAX ? UINT32_MAX : (uint32_t)total;
}

const char *suite_scenet_result_name(suite_scenet_result result) {
    switch (result) {
    case SUITE_SCENET_OK: return "OK";
    case SUITE_SCENET_DEFERRED: return "DEFERRED";
    case SUITE_SCENET_UNAVAILABLE: return "UNAVAILABLE";
    case SUITE_SCENET_BAD_STATE: return "BAD_STATE";
    case SUITE_SCENET_TERM_FAILED: return "TERM_FAILED";
    case SUITE_SCENET_POOL_FAILED: return "POOL_FAILED";
    case SUITE_SCENET_INIT_FAILED: return "INIT_FAILED";
    default: return "UNKNOWN";
    }
}
