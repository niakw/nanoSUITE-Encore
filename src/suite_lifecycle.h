#ifndef NANOSUITE_LIFECYCLE_H
#define NANOSUITE_LIFECYCLE_H

#include "component_api.h"
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    SUITE_STATE_STOPPED = 0,
    SUITE_STATE_STARTING_NETWORK,
    SUITE_STATE_STARTING_FIREWALL,
    SUITE_STATE_STARTING_DNS,
    SUITE_STATE_VERIFIED,
    SUITE_STATE_DEGRADED_DNS,
    SUITE_STATE_COMPROMISED_FIREWALL,
    SUITE_STATE_STOPPING
} suite_state;

typedef enum {
    SUITE_RESULT_OK = 0,
    SUITE_RESULT_DEGRADED_DNS,
    SUITE_RESULT_NETWORK_FAILED,
    SUITE_RESULT_FIREWALL_FAILED,
    SUITE_RESULT_DNS_FAILED,
    SUITE_RESULT_COMPROMISED,
    SUITE_RESULT_STOPPED
} suite_result;

typedef struct {
    suite_component_ops network;
    suite_component_ops firewall;
    suite_component_ops dns;

    suite_state state;
    uint64_t generation;

    unsigned network_active : 1;
    unsigned firewall_active : 1;
    unsigned dns_active : 1;
    unsigned dns_enabled : 1;
    unsigned stop_requested : 1;
} suite_runtime;

void suite_runtime_init(
    suite_runtime *runtime,
    const suite_component_ops *network,
    const suite_component_ops *firewall,
    const suite_component_ops *dns,
    int dns_enabled);

suite_result suite_runtime_start(suite_runtime *runtime);
suite_result suite_runtime_tick(suite_runtime *runtime);
suite_result suite_runtime_retry_dns(suite_runtime *runtime);
suite_result suite_runtime_stop(suite_runtime *runtime);

const char *suite_state_name(suite_state state);
const char *suite_result_name(suite_result result);

#ifdef __cplusplus
}
#endif

#endif
