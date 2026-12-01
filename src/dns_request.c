#include "dns_request.h"
#include "dns_policy.h"
#include "dns_upstream.h"

#include <string.h>

static int local_error(
    const uint8_t *request,
    size_t request_len,
    const suite_dns_question *question,
    uint16_t rcode,
    uint8_t *response,
    size_t response_cap,
    size_t *response_len) {
    return suite_dns_build_error_response(
        request, request_len, question, rcode,
        response, response_cap, response_len);
}

suite_dns_request_result suite_dns_process_request(
    const suite_dns_config *config,
    const suite_dns_transport *transport,
    const uint8_t *request,
    size_t request_len,
    uint8_t *response,
    size_t response_cap,
    size_t *response_len,
    size_t *upstream_index) {
    suite_dns_question question;
    suite_dns_wire_action action;

    if (response_len) *response_len = 0;
    if (upstream_index) *upstream_index = (size_t)-1;
    if (!config || !request || !response || !response_len)
        return SUITE_DNS_REQUEST_DROP;

    action = suite_dns_classify_request(request, request_len, &question);

    if (action == SUITE_DNS_WIRE_MALFORMED)
        return SUITE_DNS_REQUEST_DROP;

    if (action == SUITE_DNS_WIRE_FORMERR) {
        if (local_error(request, request_len, &question, 1,
                        response, response_cap, response_len) == 0)
            return SUITE_DNS_REQUEST_LOCAL_RESPONSE;
        return SUITE_DNS_REQUEST_DROP;
    }

    if (action == SUITE_DNS_WIRE_REFUSED) {
        if (local_error(request, request_len, &question, 5,
                        response, response_cap, response_len) == 0)
            return SUITE_DNS_REQUEST_LOCAL_RESPONSE;
        return SUITE_DNS_REQUEST_DROP;
    }

    /*
     * Mandatory policy is evaluated before every configurable exception or
     * override. Failure to construct a mandatory local answer never falls
     * through to an upstream transport.
     */
    if (action == SUITE_DNS_WIRE_BLOCK_A) {
        if (suite_dns_build_block_a_response(
                request, &question, response, response_cap, response_len) == 0)
            return SUITE_DNS_REQUEST_LOCAL_RESPONSE;
        return SUITE_DNS_REQUEST_DROP;
    }

    if (action == SUITE_DNS_WIRE_BLOCK_NODATA) {
        if (suite_dns_build_nodata_response(
                request, request_len, &question,
                response, response_cap, response_len) == 0)
            return SUITE_DNS_REQUEST_LOCAL_RESPONSE;
        return SUITE_DNS_REQUEST_DROP;
    }

    if (!suite_dns_config_domain_is_excepted(config, question.qname)) {
        const suite_dns_override *rule =
            suite_dns_config_find_override(config, question.qname);
        if (rule) {
            if (question.qtype == 1 || question.qtype == 255) {
                uint8_t addr[4];
                memcpy(addr, &rule->addr.s_addr, sizeof(addr));
                if (suite_dns_build_a_response(
                        request, &question, addr,
                        response, response_cap, response_len) == 0)
                    return SUITE_DNS_REQUEST_LOCAL_RESPONSE;
                return SUITE_DNS_REQUEST_DROP;
            }

            if (suite_dns_build_nodata_response(
                    request, request_len, &question,
                    response, response_cap, response_len) == 0)
                return SUITE_DNS_REQUEST_LOCAL_RESPONSE;
            return SUITE_DNS_REQUEST_DROP;
        }
    }

    if (transport && transport->exchange) {
        for (size_t i = 0; i < config->upstream_count; ++i) {
            size_t candidate_len = 0;
            suite_dns_question reply_question;

            if (transport->exchange(
                    transport->ctx,
                    &config->upstreams[i],
                    (uint32_t)config->timeout_ms,
                    request, request_len,
                    response, response_cap,
                    &candidate_len) != 0)
                continue;

            if (suite_dns_validate_upstream_response(
                    &question, response, candidate_len, &reply_question) !=
                SUITE_DNS_UPSTREAM_ACCEPT)
                continue;

            *response_len = candidate_len;
            if (upstream_index) *upstream_index = i;
            return SUITE_DNS_REQUEST_UPSTREAM_RESPONSE;
        }
    }

    if (local_error(request, request_len, &question, 2,
                    response, response_cap, response_len) == 0)
        return SUITE_DNS_REQUEST_SERVFAIL;

    return SUITE_DNS_REQUEST_DROP;
}
