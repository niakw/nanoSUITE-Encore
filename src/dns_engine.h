#ifndef NANOSUITE_DNS_ENGINE_H
#define NANOSUITE_DNS_ENGINE_H

#include "component_api.h"
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SUITE_DNS_DEFAULT_PROFILE "/data/nanosuite/nanodns4096.ini"

typedef enum {
    SUITE_DNS_STOPPED = 0,
    SUITE_DNS_PREPARED,
    SUITE_DNS_LISTENING,
    SUITE_DNS_VERIFIED,
    SUITE_DNS_DEGRADED
} suite_dns_state;

typedef struct {
    suite_dns_state state;
    size_t mandatory_rule_count;
    size_t dynamic_rule_count;
    size_t exception_count;
    size_t mandatory_duplicates_skipped;

    uint16_t bound_port4;
    uint16_t bound_port6;

    unsigned ipv4_listener_active : 1;
    unsigned ipv6_listener_active : 1;
    unsigned worker_alive : 1;
    unsigned config_fallback : 1;

    uint64_t queries;
    uint64_t local_responses;
    uint64_t upstream_responses;
    uint64_t servfail_responses;
    uint64_t dropped_packets;
} suite_dns_status;

typedef struct suite_dns_engine suite_dns_engine;

int suite_dns_engine_create(
    suite_dns_engine **out,
    const char *profile_path,
    uint16_t listen_port);

void suite_dns_engine_destroy(suite_dns_engine **engine);

suite_component_ops suite_dns_engine_component_ops(suite_dns_engine *engine);

int suite_dns_engine_get_status(
    const suite_dns_engine *engine,
    suite_dns_status *out);

#ifdef __cplusplus
}
#endif

#endif
