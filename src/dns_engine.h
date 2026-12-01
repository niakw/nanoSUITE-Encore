#ifndef NANOSUITE_DNS_ENGINE_H
#define NANOSUITE_DNS_ENGINE_H

#include "component_api.h"
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    SUITE_DNS_STOPPED = 0,
    SUITE_DNS_PREPARED,
    SUITE_DNS_LISTENING,
    SUITE_DNS_VERIFIED,
    SUITE_DNS_DEGRADED
} suite_dns_state;

typedef struct {
    const char *profile_path;
    const char *bind4;
    const char *bind6;
    uint16_t port;
    uint32_t upstream_timeout_ms;
    int enable_ipv6;
} suite_dns_config;

typedef struct {
    suite_dns_state state;
    size_t mandatory_rule_count;
    size_t dynamic_rule_count;
    size_t exception_count;
    unsigned ipv4_listener_active : 1;
    unsigned ipv6_listener_active : 1;
} suite_dns_status;

typedef struct suite_dns_engine suite_dns_engine;

suite_component_ops suite_dns_engine_component_ops(suite_dns_engine *engine);
const suite_dns_status *suite_dns_engine_status(const suite_dns_engine *engine);

#ifdef __cplusplus
}
#endif

#endif
