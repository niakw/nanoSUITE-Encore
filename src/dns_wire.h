#ifndef NANOSUITE_DNS_WIRE_H
#define NANOSUITE_DNS_WIRE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SUITE_DNS_MAX_PACKET 4096u
#define SUITE_DNS_MAX_DOMAIN 256u
#define SUITE_DNS_OVERRIDE_TTL 60u

typedef struct {
    uint16_t id;
    uint16_t flags;
    uint16_t qdcount;
    uint16_t ancount;
    uint16_t nscount;
    uint16_t arcount;
    size_t qname_offset;
    size_t question_end;
    char qname[SUITE_DNS_MAX_DOMAIN];
    uint16_t qtype;
    uint16_t qclass;
} suite_dns_question;

typedef enum {
    SUITE_DNS_WIRE_MALFORMED = -1,
    SUITE_DNS_WIRE_FORWARD = 0,
    SUITE_DNS_WIRE_BLOCK_A = 1,
    SUITE_DNS_WIRE_BLOCK_NODATA = 2,
    SUITE_DNS_WIRE_FORMERR = 3,
    SUITE_DNS_WIRE_REFUSED = 4
} suite_dns_wire_action;

int suite_dns_parse_question(
    const uint8_t *packet,
    size_t packet_len,
    suite_dns_question *question);

suite_dns_wire_action suite_dns_classify_request(
    const uint8_t *packet,
    size_t packet_len,
    suite_dns_question *question);

int suite_dns_build_error_response(
    const uint8_t *request,
    size_t request_len,
    const suite_dns_question *question,
    uint16_t rcode,
    uint8_t *response,
    size_t response_cap,
    size_t *response_len);

int suite_dns_build_nodata_response(
    const uint8_t *request,
    size_t request_len,
    const suite_dns_question *question,
    uint8_t *response,
    size_t response_cap,
    size_t *response_len);

int suite_dns_build_a_response(
    const uint8_t *request,
    const suite_dns_question *question,
    const uint8_t address[4],
    uint8_t *response,
    size_t response_cap,
    size_t *response_len);

int suite_dns_build_block_a_response(
    const uint8_t *request,
    const suite_dns_question *question,
    uint8_t *response,
    size_t response_cap,
    size_t *response_len);

int suite_dns_response_has_mandatory_target(
    const uint8_t *packet,
    size_t packet_len,
    const suite_dns_question *question);

#ifdef __cplusplus
}
#endif

#endif
