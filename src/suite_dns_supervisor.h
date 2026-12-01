#ifndef NANOSUITE_DNS_SUPERVISOR_H
#define NANOSUITE_DNS_SUPERVISOR_H

#include "suite_dns_bridge.h"
#include "suite_scenet_ps5.h"

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef suite_scenet_result (*suite_dns_lease_fn)(suite_scenet_client client);

typedef struct {
    suite_dns_lease_fn acquire;
    suite_dns_lease_fn release;
} suite_dns_lease_ops;

typedef enum {
    SUITE_DNS_STOP_NONE = 0,
    SUITE_DNS_STOP_BRIDGE_FAILED,
    SUITE_DNS_STOP_LEASE_FAILED
} suite_dns_stop_failure;

typedef struct {
    suite_dns_bridge bridge;
    suite_dns_lease_ops lease_ops;
    suite_scenet_result last_lease_result;
    suite_dns_stop_failure stop_failure;
    int enabled;
    int privileged;
    int lease_active;
    int compromised;
    int last_result;
} suite_dns_supervisor;

void suite_dns_supervisor_init(
    suite_dns_supervisor *supervisor,
    const char *profile_path,
    uint16_t port,
    int enabled,
    int privileged,
    const suite_dns_lease_ops *lease_ops);

/* 0 verified/disabled, 1 degraded-retryable, -1 compromised. */
int suite_dns_supervisor_start(suite_dns_supervisor *supervisor);
int suite_dns_supervisor_tick(suite_dns_supervisor *supervisor);

/*
 * Stops/destroys DNS first, then releases the shared SceNet lease.
 * A failed bridge teardown or lease release returns -1 and preserves the
 * outer fail-closed ownership signal.
 */
int suite_dns_supervisor_stop(suite_dns_supervisor *supervisor);

int suite_dns_supervisor_status(
    suite_dns_supervisor *supervisor,
    suite_dns_status *status);

const char *suite_dns_stop_failure_name(suite_dns_stop_failure failure);

#ifdef __cplusplus
}
#endif

#endif
