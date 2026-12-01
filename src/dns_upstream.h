#ifndef NANOSUITE_DNS_UPSTREAM_H
#define NANOSUITE_DNS_UPSTREAM_H

#include "dns_wire.h"
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    SUITE_DNS_UPSTREAM_ACCEPT = 0,
    SUITE_DNS_UPSTREAM_MALFORMED,
    SUITE_DNS_UPSTREAM_UNRELATED,
    SUITE_DNS_UPSTREAM_PROTECTED_TARGET,
    SUITE_DNS_UPSTREAM_RETRY_RCODE
} suite_dns_upstream_result;

suite_dns_upstream_result suite_dns_validate_upstream_response(
    const suite_dns_question *request_question,
    const uint8_t *response,
    size_t response_len,
    suite_dns_question *reply_question);

#ifdef __cplusplus
}
#endif

#endif
