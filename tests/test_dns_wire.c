#include "../src/dns_wire.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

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

static size_t wire_name(uint8_t *p, const char *s) {
    size_t n = 0;
    while (*s) {
        const char *dot = strchr(s, '.');
        size_t len = dot ? (size_t)(dot - s) : strlen(s);
        p[n++] = (uint8_t)len;
        memcpy(p + n, s, len);
        n += len;
        if (!dot) break;
        s = dot + 1;
    }
    p[n++] = 0;
    return n;
}

static size_t query(uint8_t *p, const char *name, uint16_t qtype, uint16_t qclass) {
    memset(p, 0, 512);
    write_u16(p + 0, 0x1234);
    write_u16(p + 2, 0x0100);
    write_u16(p + 4, 1);
    size_t n = 12 + wire_name(p + 12, name);
    write_u16(p + n, qtype);
    write_u16(p + n + 2, qclass);
    return n + 4;
}

static size_t cname_response(uint8_t *p, int section, const char *target) {
    memset(p, 0, 512);
    write_u16(p + 2, 0x8180);
    write_u16(p + 4, 1);
    write_u16(p + 6 + 2 * section, 1);
    size_t n = 12 + wire_name(p + 12, "example.org");
    write_u16(p + n, 1);
    write_u16(p + n + 2, 1);
    n += 4;
    p[n++] = 0xc0;
    p[n++] = 0x0c;
    write_u16(p + n, 5);
    write_u16(p + n + 2, 1);
    write_u32(p + n + 4, 60);
    size_t len = wire_name(p + n + 10, target);
    write_u16(p + n + 8, (uint16_t)len);
    return n + 10 + len;
}

int main(void) {
    uint8_t packet[512];
    uint8_t response[512];
    suite_dns_question q;
    size_t response_len = 0;

    size_t n = query(packet, "www.playstation.com", 1, 1);
    assert(suite_dns_classify_request(packet, n, &q) == SUITE_DNS_WIRE_BLOCK_A);
    assert(strcmp(q.qname, "www.playstation.com") == 0);
    assert(suite_dns_build_block_a_response(packet, &q, response,
                                            sizeof(response), &response_len) == 0);
    assert(response_len > q.question_end);
    assert(response[response_len - 4] == 0);
    assert(response[response_len - 3] == 0);
    assert(response[response_len - 2] == 0);
    assert(response[response_len - 1] == 0);

    n = query(packet, "WWW.PLAYSTATION.COM.", 28, 1);
    assert(suite_dns_classify_request(packet, n, &q) == SUITE_DNS_WIRE_BLOCK_NODATA);
    assert(strcmp(q.qname, "www.playstation.com") == 0);

    n = query(packet, "example.org", 1, 1);
    assert(suite_dns_classify_request(packet, n, &q) == SUITE_DNS_WIRE_FORWARD);

    n = query(packet, "example.org", 1, 3);
    assert(suite_dns_classify_request(packet, n, &q) == SUITE_DNS_WIRE_REFUSED);

    n = query(packet, "example.org", 1, 1);
    write_u16(packet + 4, 2);
    assert(suite_dns_classify_request(packet, n, &q) == SUITE_DNS_WIRE_FORMERR);

    for (int section = 0; section < 3; ++section) {
        n = cname_response(packet, section, "www.playstation.com");
        assert(suite_dns_parse_question(packet, n, &q) == 0);
        assert(suite_dns_response_has_mandatory_target(packet, n, &q));

        n = cname_response(packet, section, "example.net");
        assert(suite_dns_parse_question(packet, n, &q) == 0);
        assert(!suite_dns_response_has_mandatory_target(packet, n, &q));
        assert(suite_dns_response_has_mandatory_target(packet, n - 1, &q));
    }

    n = cname_response(packet, 0, "example.net");
    packet[15] = 0;
    assert(suite_dns_parse_question(packet, n, &q) != 0);

    n = cname_response(packet, 0, "example.net");
    packet[15] = '.';
    assert(suite_dns_parse_question(packet, n, &q) != 0);

    puts("dns wire tests: OK");
    return 0;
}
