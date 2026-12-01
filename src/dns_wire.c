#include "dns_wire.h"
#include "dns_policy.h"

#include <stdio.h>
#include <string.h>

static uint16_t read_u16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static void write_u16(uint8_t *p, uint16_t value) {
    p[0] = (uint8_t)(value >> 8);
    p[1] = (uint8_t)(value & 0xff);
}

static void write_u32(uint8_t *p, uint32_t value) {
    p[0] = (uint8_t)(value >> 24);
    p[1] = (uint8_t)((value >> 16) & 0xff);
    p[2] = (uint8_t)((value >> 8) & 0xff);
    p[3] = (uint8_t)(value & 0xff);
}

static void normalize_domain(const char *input, char *output, size_t output_size) {
    size_t out = 0;
    if (!input || !output || output_size == 0) return;

    for (; *input != '\0' && out + 1 < output_size; ++input) {
        unsigned char ch = (unsigned char)*input;
        if (ch >= 'A' && ch <= 'Z') ch = (unsigned char)(ch - 'A' + 'a');
        output[out++] = (char)ch;
    }
    while (out > 0 && output[out - 1] == '.') --out;
    output[out] = '\0';
}

static int expand_name(
    const uint8_t *packet,
    size_t packet_len,
    size_t *offset,
    char *output,
    size_t output_len) {
    size_t cursor;
    size_t end_offset = (size_t)-1;
    size_t out = 0;
    int jumps = 0;

    if (!packet || !offset || !output || output_len == 0) return -1;
    cursor = *offset;

    while (cursor < packet_len) {
        uint8_t len = packet[cursor];

        if ((len & 0xc0) == 0xc0) {
            uint16_t ptr;
            if (cursor + 1 >= packet_len) return -1;
            ptr = (uint16_t)(((len & 0x3f) << 8) | packet[cursor + 1]);
            if (ptr >= packet_len || ++jumps > 16) return -1;
            if (end_offset == (size_t)-1) end_offset = cursor + 2;
            cursor = ptr;
            continue;
        }

        if ((len & 0xc0) != 0) return -1;

        ++cursor;
        if (len == 0) {
            output[out] = '\0';
            *offset = end_offset == (size_t)-1 ? cursor : end_offset;
            return 0;
        }

        if (cursor + len > packet_len) return -1;
        if (out != 0) {
            if (out + 1 >= output_len) return -1;
            output[out++] = '.';
        }
        if (out + len >= output_len) return -1;

        for (size_t j = 0; j < len; ++j) {
            if (packet[cursor + j] == 0 || packet[cursor + j] == '.')
                return -1;
        }
        memcpy(&output[out], &packet[cursor], len);
        out += len;
        cursor += len;
    }
    return -1;
}

int suite_dns_parse_question(
    const uint8_t *packet,
    size_t packet_len,
    suite_dns_question *q) {
    size_t offset = 12;
    char normalized[SUITE_DNS_MAX_DOMAIN];

    if (!packet || !q || packet_len < 12) return -1;

    memset(q, 0, sizeof(*q));
    q->id = read_u16(&packet[0]);
    q->flags = read_u16(&packet[2]);
    q->qdcount = read_u16(&packet[4]);
    q->ancount = read_u16(&packet[6]);
    q->nscount = read_u16(&packet[8]);
    q->arcount = read_u16(&packet[10]);
    q->qname_offset = offset;

    if (q->qdcount == 0) return -1;
    if (expand_name(packet, packet_len, &offset, q->qname, sizeof(q->qname)) != 0)
        return -1;
    if (offset + 4 > packet_len) return -1;

    q->qtype = read_u16(&packet[offset]);
    q->qclass = read_u16(&packet[offset + 2]);
    q->question_end = offset + 4;

    normalize_domain(q->qname, normalized, sizeof(normalized));
    (void)snprintf(q->qname, sizeof(q->qname), "%s", normalized);
    return 0;
}

suite_dns_wire_action suite_dns_classify_request(
    const uint8_t *packet,
    size_t packet_len,
    suite_dns_question *q) {
    if (suite_dns_parse_question(packet, packet_len, q) != 0)
        return SUITE_DNS_WIRE_MALFORMED;

    /* Same standalone contract: exactly one standard class-IN question. */
    if (q->qdcount != 1 || (q->flags & 0xF800) != 0)
        return SUITE_DNS_WIRE_FORMERR;
    if (q->qclass != 1)
        return SUITE_DNS_WIRE_REFUSED;

    if (suite_dns_mandatory_match(q->qname)) {
        if (q->qtype == 1 || q->qtype == 255)
            return SUITE_DNS_WIRE_BLOCK_A;
        return SUITE_DNS_WIRE_BLOCK_NODATA;
    }

    return SUITE_DNS_WIRE_FORWARD;
}

int suite_dns_build_error_response(
    const uint8_t *request,
    size_t request_len,
    const suite_dns_question *question,
    uint16_t rcode,
    uint8_t *response,
    size_t response_cap,
    size_t *response_len) {
    size_t question_len;

    if (!request || !question || !response || !response_len) return -1;
    if (request_len < question->question_end ||
        response_cap < question->question_end)
        return -1;

    question_len = question->question_end - 12;
    memcpy(response, request, question->question_end);
    write_u16(&response[2],
              (uint16_t)(0x8000 | (question->flags & 0x0100) | 0x0080 |
                         (rcode & 0x000f)));
    write_u16(&response[4], 1);
    write_u16(&response[6], 0);
    write_u16(&response[8], 0);
    write_u16(&response[10], 0);
    *response_len = 12 + question_len;
    return 0;
}

int suite_dns_build_nodata_response(
    const uint8_t *request,
    size_t request_len,
    const suite_dns_question *question,
    uint8_t *response,
    size_t response_cap,
    size_t *response_len) {
    return suite_dns_build_error_response(
        request, request_len, question, 0, response, response_cap, response_len);
}

int suite_dns_build_a_response(
    const uint8_t *request,
    const suite_dns_question *question,
    const uint8_t address[4],
    uint8_t *response,
    size_t response_cap,
    size_t *response_len) {
    size_t offset;

    if (!request || !question || !address || !response || !response_len) return -1;
    if (question->question_end < 12 ||
        response_cap < question->question_end + 16)
        return -1;

    memcpy(response, request, question->question_end);
    write_u16(&response[2],
              (uint16_t)(0x8000 | (question->flags & 0x0100) | 0x0080));
    write_u16(&response[4], 1);
    write_u16(&response[6], 1);
    write_u16(&response[8], 0);
    write_u16(&response[10], 0);

    offset = question->question_end;
    write_u16(&response[offset], 0xc00c);
    offset += 2;
    write_u16(&response[offset], 1);
    offset += 2;
    write_u16(&response[offset], 1);
    offset += 2;
    write_u32(&response[offset], SUITE_DNS_OVERRIDE_TTL);
    offset += 4;
    write_u16(&response[offset], 4);
    offset += 2;
    memcpy(&response[offset], address, 4);
    offset += 4;

    *response_len = offset;
    return 0;
}

int suite_dns_build_block_a_response(
    const uint8_t *request,
    const suite_dns_question *question,
    uint8_t *response,
    size_t response_cap,
    size_t *response_len) {
    static const uint8_t blocked[4] = {0, 0, 0, 0};
    return suite_dns_build_a_response(
        request, question, blocked, response, response_cap, response_len);
}

int suite_dns_response_has_mandatory_target(
    const uint8_t *packet,
    size_t packet_len,
    const suite_dns_question *question) {
    size_t cursor;
    size_t records;

    if (!packet || !question || question->question_end > packet_len) return 1;

    cursor = question->question_end;
    records = (size_t)question->ancount + question->nscount + question->arcount;

    for (size_t i = 0; i < records; ++i) {
        char owner[SUITE_DNS_MAX_DOMAIN];
        char target[SUITE_DNS_MAX_DOMAIN];
        uint16_t type, rdlength;
        size_t rdata_start, name_cursor;

        if (expand_name(packet, packet_len, &cursor, owner, sizeof(owner)) != 0 ||
            cursor + 10 > packet_len)
            return 1;

        normalize_domain(owner, owner, sizeof(owner));
        if (suite_dns_mandatory_match(owner)) return 1;

        type = read_u16(packet + cursor);
        rdlength = read_u16(packet + cursor + 8);
        cursor += 10;
        rdata_start = cursor;
        if ((size_t)rdlength > packet_len - cursor) return 1;

        name_cursor = rdata_start;
        if (type == 15 || type == 64 || type == 65) {
            if (rdlength < 3) return 1;
            name_cursor += 2;
        } else if (type == 33) {
            if (rdlength < 7) return 1;
            name_cursor += 6;
        }

        if (type == 2 || type == 5 || type == 12 || type == 15 ||
            type == 33 || type == 39 || type == 64 || type == 65) {
            if (expand_name(packet, packet_len, &name_cursor, target,
                            sizeof(target)) != 0 ||
                name_cursor > rdata_start + rdlength)
                return 1;
            normalize_domain(target, target, sizeof(target));
            if (suite_dns_mandatory_match(target)) return 1;
        }

        cursor = rdata_start + rdlength;
    }
    return 0;
}
