#define _POSIX_C_SOURCE 200809L
#include "../src/dns_engine.h"

#include <arpa/inet.h>
#include <assert.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static void write_u16(unsigned char *p, unsigned short value) {
    p[0] = (unsigned char)(value >> 8);
    p[1] = (unsigned char)(value & 0xff);
}

static size_t wire_name(unsigned char *p, const char *s) {
    size_t n = 0;
    while (*s) {
        const char *dot = strchr(s, '.');
        size_t len = dot ? (size_t)(dot - s) : strlen(s);
        p[n++] = (unsigned char)len;
        memcpy(p + n, s, len);
        n += len;
        if (!dot) break;
        s = dot + 1;
    }
    p[n++] = 0;
    return n;
}

static size_t query(unsigned char *p, const char *name) {
    memset(p, 0, 512);
    write_u16(p, 0x7788);
    write_u16(p + 2, 0x0100);
    write_u16(p + 4, 1);
    size_t n = 12 + wire_name(p + 12, name);
    write_u16(p + n, 1);
    write_u16(p + n + 2, 1);
    return n + 4;
}

int main(void) {
    suite_dns_engine *engine = NULL;
    suite_dns_status status;
    suite_component_ops ops;
    int client = -1;
    struct sockaddr_in server;
    unsigned char request[512], response[512];
    struct pollfd pfd;
    ssize_t received;

    /* Missing profile intentionally exercises safe compiled-policy fallback. */
    assert(suite_dns_engine_create(&engine, "/tmp/nanosuite-no-such-profile.ini", 0) == 0);
    assert(engine != NULL);

    ops = suite_dns_engine_component_ops(engine);
    assert(ops.prepare(ops.ctx) == SUITE_COMPONENT_OK);
    assert(ops.start(ops.ctx) == SUITE_COMPONENT_OK);
    assert(ops.verify(ops.ctx) == SUITE_COMPONENT_RETRYABLE);

    assert(suite_dns_engine_get_status(engine, &status) == 0);
    assert(status.state == SUITE_DNS_DEGRADED);
    assert(status.config_fallback);
    assert(status.mandatory_rule_count == 1719u);
    assert(status.ipv4_listener_active);
    assert(status.worker_alive);
    assert(status.bound_port4 != 0);

    client = socket(AF_INET, SOCK_DGRAM, 0);
    assert(client >= 0);

    memset(&server, 0, sizeof(server));
    server.sin_family = AF_INET;
    server.sin_port = htons(status.bound_port4);
    assert(inet_pton(AF_INET, "127.0.0.1", &server.sin_addr) == 1);

    size_t request_len = query(request, "www.playstation.com");
    assert(sendto(client, request, request_len, 0,
                  (struct sockaddr *)&server, sizeof(server)) ==
           (ssize_t)request_len);

    pfd.fd = client;
    pfd.events = POLLIN;
    pfd.revents = 0;
    assert(poll(&pfd, 1, 2000) == 1);
    assert(pfd.revents & POLLIN);

    received = recv(client, response, sizeof(response), 0);
    assert(received > (ssize_t)request_len);
    assert(response[received - 4] == 0);
    assert(response[received - 3] == 0);
    assert(response[received - 2] == 0);
    assert(response[received - 1] == 0);

    for (int i = 0; i < 20; ++i) {
        assert(suite_dns_engine_get_status(engine, &status) == 0);
        if (status.local_responses >= 1) break;
        struct timespec ts = {.tv_sec=0,.tv_nsec=10000000L};
        (void)nanosleep(&ts, NULL);
    }
    assert(status.queries >= 1);
    assert(status.local_responses >= 1);

    assert(ops.tick(ops.ctx) == SUITE_COMPONENT_RETRYABLE);
    assert(ops.stop(ops.ctx) == SUITE_COMPONENT_OK);

    assert(suite_dns_engine_get_status(engine, &status) == 0);
    assert(status.state == SUITE_DNS_STOPPED);
    assert(!status.ipv4_listener_active);
    assert(!status.worker_alive);

    close(client);
    assert(suite_dns_engine_destroy(&engine) == 0);
    assert(engine == NULL);

    puts("dns engine integration tests: OK");
    return 0;
}
