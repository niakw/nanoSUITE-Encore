#include "dns_upstream.h"

#include <string.h>

suite_dns_upstream_result suite_dns_validate_upstream_response(
    const suite_dns_question *request_question,
    const uint8_t *response,
    size_t response_len,
    suite_dns_question *reply_question) {
    suite_dns_question local;
    suite_dns_question *reply = reply_question ? reply_question : &local;

    if (!request_question || !response || response_len < 12)
        return SUITE_DNS_UPSTREAM_MALFORMED;

    if (suite_dns_parse_question(response, response_len, reply) != 0)
        return SUITE_DNS_UPSTREAM_MALFORMED;

    if (reply->id != request_question->id ||
        (reply->flags & 0x8000) == 0 ||
        (reply->flags & 0x7800) != 0 ||
        reply->qdcount != 1 ||
        reply->qtype != request_question->qtype ||
        reply->qclass != request_question->qclass ||
        strcmp(reply->qname, request_question->qname) != 0)
        return SUITE_DNS_UPSTREAM_UNRELATED;

    if (suite_dns_response_has_mandatory_target(response, response_len, reply))
        return SUITE_DNS_UPSTREAM_PROTECTED_TARGET;

    if ((reply->flags & 0x000f) == 2 || (reply->flags & 0x000f) == 5)
        return SUITE_DNS_UPSTREAM_RETRY_RCODE;

    return SUITE_DNS_UPSTREAM_ACCEPT;
}
