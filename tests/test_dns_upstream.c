#include "../src/dns_upstream.h"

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
static size_t make_question(uint8_t *p, const char *name) {
    memset(p, 0, 512);
    write_u16(p, 0x4242);
    write_u16(p + 2, 0x0100);
    write_u16(p + 4, 1);
    size_t n = 12 + wire_name(p + 12, name);
    write_u16(p + n, 1);
    write_u16(p + n + 2, 1);
    return n + 4;
}
static size_t make_reply(uint8_t *p, const char *name, uint16_t rcode) {
    size_t n = make_question(p, name);
    write_u16(p + 2, (uint16_t)(0x8180 | (rcode & 0xf)));
    return n;
}
static size_t add_cname(uint8_t *p, size_t n, const char *target) {
    write_u16(p + 6, 1);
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
    uint8_t request[512], response[512];
    suite_dns_question q, reply;

    size_t request_len = make_question(request, "example.org");
    assert(suite_dns_parse_question(request, request_len, &q) == 0);

    size_t n = make_reply(response, "example.org", 0);
    assert(suite_dns_validate_upstream_response(&q, response, n, &reply) ==
           SUITE_DNS_UPSTREAM_ACCEPT);

    n = make_reply(response, "example.org", 2);
    assert(suite_dns_validate_upstream_response(&q, response, n, NULL) ==
           SUITE_DNS_UPSTREAM_RETRY_RCODE);

    n = make_reply(response, "example.org", 5);
    assert(suite_dns_validate_upstream_response(&q, response, n, NULL) ==
           SUITE_DNS_UPSTREAM_RETRY_RCODE);

    n = make_reply(response, "different.example", 0);
    assert(suite_dns_validate_upstream_response(&q, response, n, NULL) ==
           SUITE_DNS_UPSTREAM_UNRELATED);

    n = make_reply(response, "example.org", 0);
    response[0] = 0x99;
    assert(suite_dns_validate_upstream_response(&q, response, n, NULL) ==
           SUITE_DNS_UPSTREAM_UNRELATED);

    n = make_reply(response, "example.org", 0);
    n = add_cname(response, n, "www.playstation.com");
    assert(suite_dns_validate_upstream_response(&q, response, n, NULL) ==
           SUITE_DNS_UPSTREAM_PROTECTED_TARGET);

    assert(suite_dns_validate_upstream_response(&q, response, 8, NULL) ==
           SUITE_DNS_UPSTREAM_MALFORMED);

    puts("dns upstream validation tests: OK");
    return 0;
}
