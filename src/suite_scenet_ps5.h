#ifndef NANOSUITE_SCENET_PS5_H
#define NANOSUITE_SCENET_PS5_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    SUITE_SCENET_CLIENT_ROUTE_GUARD = 0,
    SUITE_SCENET_CLIENT_NATIVE_SELECTIVE,
    SUITE_SCENET_CLIENT_DUMP,
    SUITE_SCENET_CLIENT_SONY_ADAPTER,
    SUITE_SCENET_CLIENT_FIREWALL_UPDATE,
    SUITE_SCENET_CLIENT_DNS,
    SUITE_SCENET_CLIENT_COUNT
} suite_scenet_client;

typedef enum {
    SUITE_SCENET_OK = 0,
    SUITE_SCENET_DEFERRED = 1,
    SUITE_SCENET_UNAVAILABLE = -1,
    SUITE_SCENET_BAD_STATE = -2,
    SUITE_SCENET_TERM_FAILED = -3,
    SUITE_SCENET_POOL_FAILED = -4
} suite_scenet_result;

/*
 * Open exactly one process-level libSceNet initialization lease and one
 * process-level 64 KiB SceNet socket pool shared by the integrated DNS layer.
 * A non-negative sceNetInit return is accepted, matching the validated
 * route/native Firewall backends. Exact ABI users may validate init_raw
 * separately after acquiring their client lease.
 */
suite_scenet_result suite_scenet_ps5_open(void);

/* Client leases prevent the final sceNetTerm while a backend still owns state. */
suite_scenet_result suite_scenet_ps5_client_acquire(suite_scenet_client client);
suite_scenet_result suite_scenet_ps5_client_release(suite_scenet_client client);

/* Raw return from the one real sceNetInit call. */
int suite_scenet_ps5_init_raw(int *raw_out);

/*
 * Register an exact sceNetTerm value required by an ABI-qualified client.
 * Multiple exact requirements must agree.
 */
suite_scenet_result suite_scenet_ps5_require_term_raw(int32_t expected_raw);

/*
 * Destroy the shared socket pool, then release the process-level base lease.
 * The real sceNetTerm happens only
 * when every backend lease was released. If a backend retained recovery
 * state, returns DEFERRED and intentionally keeps libSceNet initialized.
 */
suite_scenet_result suite_scenet_ps5_close(int *term_raw_out);

uint32_t suite_scenet_ps5_active_clients(void);
const char *suite_scenet_result_name(suite_scenet_result result);

#ifdef __cplusplus
}
#endif

#endif
