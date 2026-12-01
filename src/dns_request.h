#ifndef NANOSUITE_DNS_REQUEST_H
#define NANOSUITE_DNS_REQUEST_H

#include "dns_config.h"
#include "dns_wire.h"
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef int (*suite_dns_exchange_fn)(
    void *ctx,
    const suite_dns_upstream *upstream,
    uint32_t timeout_ms,
    const uint8_t *request,
    size_t request_len,
    uint8_t *response,
    size_t response_cap,
    size_t *response_len);

typedef struct {
    suite_dns_exchange_fn exchange;
    void *ctx;
} suite_dns_transport;

typedef enum {
    SUITE_DNS_REQUEST_DROP = 0,
    SUITE_DNS_REQUEST_LOCAL_RESPONSE,
    SUITE_DNS_REQUEST_UPSTREAM_RESPONSE,
    SUITE_DNS_REQUEST_SERVFAIL
} suite_dns_request_result;

suite_dns_request_result suite_dns_process_request(
    const suite_dns_config *config,
    const suite_dns_transport *transport,
    const uint8_t *request,
    size_t request_len,
    uint8_t *response,
    size_t response_cap,
    size_t *response_len,
    size_t *upstream_index);

#ifdef __cplusplus
}
#endif

#endif
