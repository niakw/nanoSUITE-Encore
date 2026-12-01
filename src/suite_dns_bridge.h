#ifndef NANOSUITE_DNS_BRIDGE_H
#define NANOSUITE_DNS_BRIDGE_H

#include "dns_engine.h"
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    suite_dns_engine *engine;
    suite_component_ops ops;
    const char *profile_path;
    uint16_t port;
    uint64_t next_retry_ms;
    unsigned prepared : 1;
    unsigned started : 1;
    unsigned compromised : 1;
} suite_dns_bridge;

void suite_dns_bridge_init(
    suite_dns_bridge *bridge,
    const char *profile_path,
    uint16_t port);

/* 0 verified, 1 degraded/retryable, -1 compromised. */
int suite_dns_bridge_start(suite_dns_bridge *bridge);
int suite_dns_bridge_tick(suite_dns_bridge *bridge);

/* 0 clean; -1 means the caller must retain fail-closed outer state. */
int suite_dns_bridge_stop(suite_dns_bridge *bridge);

int suite_dns_bridge_status(
    suite_dns_bridge *bridge,
    suite_dns_status *status);

#ifdef __cplusplus
}
#endif

#endif
