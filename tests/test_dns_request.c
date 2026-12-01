#include "../src/dns_request.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    int calls;
    int success_on;
    int protected_alias_on;
    int servfail_on;
} fake_transport;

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
static size_t query(uint8_t *p, const char *name, uint16_t type) {
    memset(p, 0, 512);
    write_u16(p, 0x3344);
    write_u16(p + 2, 0x0100);
    write_u16(p + 4, 1);
    size_t n = 12 + wire_name(p + 12, name);
    write_u16(p + n, type);
    write_u16(p + n + 2, 1);
    return n + 4;
}
static size_t add_cname(uint8_t *p, size_t n, const char *target) {
    write_u16(p + 6, 1);
    p[n++] = 0xc0; p[n++] = 0x0c;
    write_u16(p + n, 5);
    write_u16(p + n + 2, 1);
    write_u32(p + n + 4, 60);
    size_t len = wire_name(p + n + 10, target);
    write_u16(p + n + 8, (uint16_t)len);
    return n + 10 + len;
}

static int exchange(
    void *ctx,
    const suite_dns_upstream *upstream,
    uint32_t timeout_ms,
    const uint8_t *request,
    size_t request_len,
    uint8_t *response,
    size_t response_cap,
    size_t *response_len) {
    fake_transport *f = ctx;
    int call = f->calls++;
    (void)upstream;
    assert(timeout_ms > 0);
    assert(request_len <= response_cap);

    if (call != f->success_on &&
        call != f->protected_alias_on &&
        call != f->servfail_on)
        return -1;

    memcpy(response, request, request_len);
    write_u16(response + 2, 0x8180);
    *response_len = request_len;

    if (call == f->servfail_on) {
        write_u16(response + 2, 0x8182);
    } else if (call == f->protected_alias_on) {
        *response_len = add_cname(
            response, request_len, "www.playstation.com");
    }
    return 0;
}

static void test_mandatory_never_calls_upstream(void) {
    suite_dns_config cfg = {0};
    suite_dns_config_defaults(&cfg);
    fake_transport fake = {.success_on = 0, .protected_alias_on = -1, .servfail_on = -1};
    suite_dns_transport t = {.exchange = exchange, .ctx = &fake};
    uint8_t req[512], resp[512];
    size_t out = 0, upstream = 99;
    size_t n = query(req, "www.playstation.com", 1);

    assert(suite_dns_process_request(
        &cfg, &t, req, n, resp, sizeof(resp), &out, &upstream) ==
        SUITE_DNS_REQUEST_LOCAL_RESPONSE);
    assert(fake.calls == 0);
    assert(upstream == (size_t)-1);
    assert(out > n);
    assert(resp[out - 1] == 0 && resp[out - 2] == 0 &&
           resp[out - 3] == 0 && resp[out - 4] == 0);
    suite_dns_config_release(&cfg);
}

static void test_dynamic_override_and_exception(void) {
    static const char profile[] =
        "[overrides]\n"
        "special.example=10.20.30.40\n"
        "*.except.example=5.6.7.8\n"
        "[exceptions]\n"
        "allowed.except.example\n";
    suite_dns_config cfg = {0};
    assert(suite_dns_config_parse_text(&cfg, profile, sizeof(profile)-1) == 0);

    fake_transport fake = {.success_on = 0, .protected_alias_on = -1, .servfail_on = -1};
    suite_dns_transport t = {.exchange = exchange, .ctx = &fake};
    uint8_t req[512], resp[512];
    size_t out, upstream;

    size_t n = query(req, "special.example", 1);
    assert(suite_dns_process_request(&cfg,&t,req,n,resp,sizeof(resp),&out,&upstream)
           == SUITE_DNS_REQUEST_LOCAL_RESPONSE);
    assert(fake.calls == 0);
    assert(resp[out-4] == 10 && resp[out-3] == 20 &&
           resp[out-2] == 30 && resp[out-1] == 40);

    n = query(req, "allowed.except.example", 1);
    assert(suite_dns_process_request(&cfg,&t,req,n,resp,sizeof(resp),&out,&upstream)
           == SUITE_DNS_REQUEST_UPSTREAM_RESPONSE);
    assert(fake.calls == 1);
    assert(upstream == 0);

    suite_dns_config_release(&cfg);
}

static void test_failover_rejects_bad_upstream_answers(void) {
    suite_dns_config cfg = {0};
    suite_dns_config_defaults(&cfg);

    fake_transport fake = {
        .success_on = 2,
        .protected_alias_on = 0,
        .servfail_on = 1
    };
    suite_dns_transport t = {.exchange = exchange, .ctx = &fake};
    uint8_t req[512], resp[512];
    size_t out, upstream;
    size_t n = query(req, "example.org", 1);

    assert(suite_dns_process_request(
        &cfg,&t,req,n,resp,sizeof(resp),&out,&upstream) ==
        SUITE_DNS_REQUEST_UPSTREAM_RESPONSE);
    assert(fake.calls == 3);
    assert(upstream == 2);

    suite_dns_config_release(&cfg);
}

static void test_all_upstreams_fail_returns_servfail(void) {
    suite_dns_config cfg = {0};
    suite_dns_config_defaults(&cfg);

    fake_transport fake = {.success_on = -1, .protected_alias_on = -1, .servfail_on = -1};
    suite_dns_transport t = {.exchange = exchange, .ctx = &fake};
    uint8_t req[512], resp[512];
    size_t out, upstream;
    size_t n = query(req, "example.org", 1);

    assert(suite_dns_process_request(
        &cfg,&t,req,n,resp,sizeof(resp),&out,&upstream) ==
        SUITE_DNS_REQUEST_SERVFAIL);
    assert(fake.calls == 4);
    assert(upstream == (size_t)-1);
    assert((resp[3] & 0x0f) == 2);

    suite_dns_config_release(&cfg);
}

int main(void) {
    test_mandatory_never_calls_upstream();
    test_dynamic_override_and_exception();
    test_failover_rejects_bad_upstream_answers();
    test_all_upstreams_fail_returns_servfail();
    puts("dns request tests: OK");
    return 0;
}
