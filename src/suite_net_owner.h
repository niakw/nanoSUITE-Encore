#ifndef NANOSUITE_NET_OWNER_H
#define NANOSUITE_NET_OWNER_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef int (*suite_net_init_fn)(void *ctx);
typedef int (*suite_net_term_fn)(void *ctx);

typedef enum {
    SUITE_NET_OK = 0,
    SUITE_NET_ALREADY_ACTIVE,
    SUITE_NET_DEFERRED,
    SUITE_NET_INIT_FAILED,
    SUITE_NET_TERM_FAILED,
    SUITE_NET_BAD_STATE
} suite_net_result;

typedef struct {
    suite_net_init_fn init;
    suite_net_term_fn term;
    void *ctx;

    uint32_t leases;
    uint32_t recovery_obligations;

    unsigned initialized : 1;
    unsigned term_failed : 1;
} suite_net_owner;

void suite_net_owner_init(
    suite_net_owner *owner,
    suite_net_init_fn init_fn,
    suite_net_term_fn term_fn,
    void *ctx);

suite_net_result suite_net_acquire(suite_net_owner *owner);
suite_net_result suite_net_release(suite_net_owner *owner);

suite_net_result suite_net_hold_recovery(suite_net_owner *owner);
suite_net_result suite_net_release_recovery(suite_net_owner *owner);

/*
 * Explicit finalization for the suite shutdown path.
 *
 * Returns DEFERRED while leases or recovery obligations remain.
 * On TERM_FAILED the owner intentionally remains initialized so a caller can
 * preserve context and report compromised shutdown instead of lying about a
 * successful teardown.
 */
suite_net_result suite_net_finalize(suite_net_owner *owner);

const char *suite_net_result_name(suite_net_result result);

#ifdef __cplusplus
}
#endif

#endif
