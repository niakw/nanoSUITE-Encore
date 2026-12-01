#define _POSIX_C_SOURCE 200809L
#include "dns_engine.h"

#include "dns_config.h"
#include "dns_policy.h"
#include "dns_request.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define DNS_PORT 53u
#define LISTENER_RETRY_MS 1000
#define POLL_SLICE_MS 100
#define MAX_DRAIN_PACKETS 64u
#define PROFILE_PATH_MAX 256u

struct suite_dns_engine {
    char profile_path[PROFILE_PATH_MAX];
    uint16_t requested_port;

    suite_dns_config config;
    int config_ready;
    int config_fallback;

    pthread_mutex_t listener_lock;
    int listener4;
    int listener6;
    uint16_t bound_port4;
    uint16_t bound_port6;
    int64_t retry4_at_ms;
    int64_t retry6_at_ms;

    int upstream_fds[SUITE_DNS_MAX_UPSTREAMS];

    pthread_t worker;
    int worker_created;
    atomic_int worker_stop;
    atomic_int worker_done;

    atomic_ullong queries;
    atomic_ullong local_responses;
    atomic_ullong upstream_responses;
    atomic_ullong servfail_responses;
    atomic_ullong dropped_packets;

    suite_dns_state state;
};

static int64_t now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int set_nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return -1;
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

static void close_fd(int *fd) {
    if (fd && *fd >= 0) {
        (void)close(*fd);
        *fd = -1;
    }
}

static int listener_fd(suite_dns_engine *e, int family) {
    int fd;
    pthread_mutex_lock(&e->listener_lock);
    fd = family == AF_INET ? e->listener4 : e->listener6;
    pthread_mutex_unlock(&e->listener_lock);
    return fd;
}

static uint16_t listener_port(suite_dns_engine *e, int family) {
    uint16_t port;
    pthread_mutex_lock(&e->listener_lock);
    port = family == AF_INET ? e->bound_port4 : e->bound_port6;
    pthread_mutex_unlock(&e->listener_lock);
    return port;
}

static uint16_t socket_bound_port(int fd, int family) {
    if (family == AF_INET) {
        struct sockaddr_in addr;
        socklen_t len = sizeof(addr);
        memset(&addr, 0, sizeof(addr));
        if (getsockname(fd, (struct sockaddr *)&addr, &len) != 0) return 0;
        return ntohs(addr.sin_port);
    }

    {
        struct sockaddr_in6 addr;
        socklen_t len = sizeof(addr);
        memset(&addr, 0, sizeof(addr));
        if (getsockname(fd, (struct sockaddr *)&addr, &len) != 0) return 0;
        return ntohs(addr.sin6_port);
    }
}

static int open_listener4(suite_dns_engine *e) {
    struct sockaddr_in addr;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;

    if (set_nonblocking(fd) != 0) {
        close_fd(&fd);
        return -1;
    }

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(e->requested_port);
    addr.sin_addr = e->config.bind_addr;

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close_fd(&fd);
        return -1;
    }

    {
        uint16_t port = socket_bound_port(fd, AF_INET);
        if (!port) {
            close_fd(&fd);
            return -1;
        }
        pthread_mutex_lock(&e->listener_lock);
        e->listener4 = fd;
        e->bound_port4 = port;
        pthread_mutex_unlock(&e->listener_lock);
    }
    e->retry4_at_ms = 0;
    return 0;
}

static int open_listener6(suite_dns_engine *e) {
    struct sockaddr_in6 addr;
    int fd;
    uint16_t port;

    if (!e->config.bind6_enabled) return -1;

    fd = socket(AF_INET6, SOCK_DGRAM, 0);
    if (fd < 0) return -1;

    if (set_nonblocking(fd) != 0) {
        close_fd(&fd);
        return -1;
    }

#ifdef IPV6_V6ONLY
    {
        int v6only = 1;
        (void)setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));
    }
#endif

    /*
     * Port 0 is used by host tests. In that case bind IPv6 to the already
     * allocated IPv4 port so both listeners still represent one DNS service.
     */
    port = e->requested_port ? e->requested_port : listener_port(e, AF_INET);

    memset(&addr, 0, sizeof(addr));
    addr.sin6_family = AF_INET6;
    addr.sin6_port = htons(port);
    addr.sin6_addr = e->config.bind6_addr;

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close_fd(&fd);
        return -1;
    }

    {
        uint16_t bound = socket_bound_port(fd, AF_INET6);
        if (!bound) {
            close_fd(&fd);
            return -1;
        }
        pthread_mutex_lock(&e->listener_lock);
        e->listener6 = fd;
        e->bound_port6 = bound;
        pthread_mutex_unlock(&e->listener_lock);
    }
    e->retry6_at_ms = 0;
    return 0;
}

static void invalidate_listener(suite_dns_engine *e, int family) {
    pthread_mutex_lock(&e->listener_lock);
    if (family == AF_INET) {
        close_fd(&e->listener4);
        e->bound_port4 = 0;
    } else {
        close_fd(&e->listener6);
        e->bound_port6 = 0;
    }
    pthread_mutex_unlock(&e->listener_lock);

    if (family == AF_INET)
        e->retry4_at_ms = now_ms() + LISTENER_RETRY_MS;
    else
        e->retry6_at_ms = now_ms() + LISTENER_RETRY_MS;
}

static int open_upstream_socket(const suite_dns_upstream *upstream) {
    struct sockaddr_in addr;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;

    if (set_nonblocking(fd) != 0) {
        close_fd(&fd);
        return -1;
    }

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(DNS_PORT);
    addr.sin_addr = upstream->addr;

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close_fd(&fd);
        return -1;
    }

    return fd;
}

static int drain_upstream(suite_dns_engine *e, int fd) {
    uint8_t discard[SUITE_DNS_MAX_PACKET];
    struct pollfd pfd = {.fd = fd, .events = POLLIN, .revents = 0};

    for (size_t i = 0; i < MAX_DRAIN_PACKETS; ++i) {
        ssize_t n;
        if (atomic_load_explicit(&e->worker_stop, memory_order_acquire))
            return -1;

        pfd.revents = 0;
        if (poll(&pfd, 1, 0) <= 0) return 0;
        if ((pfd.revents & POLLIN) == 0)
            return (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) ? -1 : 0;

        n = recv(fd, discard, sizeof(discard), 0);
        if (n <= 0) return -1;
    }

    return atomic_load_explicit(&e->worker_stop, memory_order_acquire) ? -1 : 0;
}

static int upstream_index(
    const suite_dns_engine *e,
    const suite_dns_upstream *upstream) {
    if (!e || !upstream) return -1;
    for (size_t i = 0; i < e->config.upstream_count; ++i) {
        if (upstream == &e->config.upstreams[i]) return (int)i;
    }
    return -1;
}

static int exchange_upstream(
    void *ctx,
    const suite_dns_upstream *upstream,
    uint32_t timeout_ms,
    const uint8_t *request,
    size_t request_len,
    uint8_t *response,
    size_t response_cap,
    size_t *response_len) {
    suite_dns_engine *e = ctx;
    int idx = upstream_index(e, upstream);
    int fd;
    int64_t deadline;
    struct pollfd pfd;

    if (idx < 0 || !request || !response || !response_len) return -1;
    if (atomic_load_explicit(&e->worker_stop, memory_order_acquire)) return -1;

    fd = e->upstream_fds[idx];
    if (fd < 0) {
        fd = open_upstream_socket(upstream);
        if (fd < 0) return -1;
        e->upstream_fds[idx] = fd;
    }

    if (drain_upstream(e, fd) != 0) {
        close_fd(&e->upstream_fds[idx]);
        fd = open_upstream_socket(upstream);
        if (fd < 0) return -1;
        e->upstream_fds[idx] = fd;
    }

    if (send(fd, request, request_len, 0) < 0) {
        close_fd(&e->upstream_fds[idx]);
        return -1;
    }

    deadline = now_ms() + (int64_t)timeout_ms;
    pfd.fd = fd;
    pfd.events = POLLIN;
    pfd.revents = 0;

    while (!atomic_load_explicit(&e->worker_stop, memory_order_acquire)) {
        int64_t remaining = deadline - now_ms();
        int wait_ms;
        int rc;

        if (remaining <= 0) {
            close_fd(&e->upstream_fds[idx]);
            return -1;
        }

        wait_ms = remaining > POLL_SLICE_MS ? POLL_SLICE_MS : (int)remaining;
        pfd.revents = 0;
        rc = poll(&pfd, 1, wait_ms);

        if (rc == 0) continue;
        if (rc < 0) {
            if (errno == EINTR) continue;
            close_fd(&e->upstream_fds[idx]);
            return -1;
        }

        if (pfd.revents & POLLIN) {
            ssize_t n = recv(fd, response, response_cap, 0);
            if (n < 0) {
                if (errno == EAGAIN || errno == EINTR) continue;
                close_fd(&e->upstream_fds[idx]);
                return -1;
            }
            if (n < 12) {
                close_fd(&e->upstream_fds[idx]);
                return -1;
            }
            *response_len = (size_t)n;
            return 0;
        }

        if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) {
            close_fd(&e->upstream_fds[idx]);
            return -1;
        }
    }

    return -1;
}

static int listener_needs_reopen(int err) {
    return err == EBADF || err == EINVAL || err == ENOTSOCK;
}

static void handle_listener(suite_dns_engine *e, int family, int fd) {
    uint8_t request[SUITE_DNS_MAX_PACKET];
    uint8_t response[SUITE_DNS_MAX_PACKET];
    struct sockaddr_storage client;
    socklen_t client_len = sizeof(client);
    ssize_t n;
    size_t response_len = 0;
    size_t upstream = (size_t)-1;
    suite_dns_transport transport = {
        .exchange = exchange_upstream,
        .ctx = e
    };
    suite_dns_request_result result;

    memset(&client, 0, sizeof(client));
    n = recvfrom(fd, request, sizeof(request), 0,
                 (struct sockaddr *)&client, &client_len);

    if (n < 0) {
        if (errno == EAGAIN || errno == EINTR) return;
        if (listener_needs_reopen(errno)) invalidate_listener(e, family);
        return;
    }

    atomic_fetch_add_explicit(&e->queries, 1, memory_order_relaxed);

    result = suite_dns_process_request(
        &e->config, &transport,
        request, (size_t)n,
        response, sizeof(response), &response_len, &upstream);

    if (result == SUITE_DNS_REQUEST_DROP) {
        atomic_fetch_add_explicit(&e->dropped_packets, 1, memory_order_relaxed);
        return;
    }

    if (sendto(fd, response, response_len, 0,
               (struct sockaddr *)&client, client_len) < 0) {
        if (listener_needs_reopen(errno)) invalidate_listener(e, family);
        return;
    }

    if (result == SUITE_DNS_REQUEST_LOCAL_RESPONSE)
        atomic_fetch_add_explicit(&e->local_responses, 1, memory_order_relaxed);
    else if (result == SUITE_DNS_REQUEST_UPSTREAM_RESPONSE)
        atomic_fetch_add_explicit(&e->upstream_responses, 1, memory_order_relaxed);
    else if (result == SUITE_DNS_REQUEST_SERVFAIL)
        atomic_fetch_add_explicit(&e->servfail_responses, 1, memory_order_relaxed);

    (void)upstream;
}

static void maybe_restore_listeners(suite_dns_engine *e) {
    int64_t now = now_ms();

    if (listener_fd(e, AF_INET) < 0 && now >= e->retry4_at_ms)
        (void)open_listener4(e);

    if (e->config.bind6_enabled &&
        listener_fd(e, AF_INET6) < 0 &&
        now >= e->retry6_at_ms)
        (void)open_listener6(e);
}

static void *dns_worker(void *opaque) {
    suite_dns_engine *e = opaque;

    while (!atomic_load_explicit(&e->worker_stop, memory_order_acquire)) {
        struct pollfd pfds[2];
        int families[2];
        nfds_t count = 0;
        int rc;

        maybe_restore_listeners(e);

        {
            int fd4 = listener_fd(e, AF_INET);
            int fd6 = listener_fd(e, AF_INET6);
            if (fd4 >= 0) {
                pfds[count] = (struct pollfd){.fd=fd4,.events=POLLIN,.revents=0};
                families[count++] = AF_INET;
            }
            if (fd6 >= 0) {
                pfds[count] = (struct pollfd){.fd=fd6,.events=POLLIN,.revents=0};
                families[count++] = AF_INET6;
            }
        }

        if (count == 0) {
            struct timespec ts = {.tv_sec=0,.tv_nsec=100000000L};
            (void)nanosleep(&ts, NULL);
            continue;
        }

        rc = poll(pfds, count, POLL_SLICE_MS);
        if (rc < 0) {
            if (errno == EINTR) continue;
            for (nfds_t i = 0; i < count; ++i)
                invalidate_listener(e, families[i]);
            continue;
        }
        if (rc == 0) continue;

        for (nfds_t i = 0; i < count; ++i) {
            if (pfds[i].revents & POLLIN)
                handle_listener(e, families[i], pfds[i].fd);
            else if (pfds[i].revents & (POLLERR | POLLHUP | POLLNVAL))
                invalidate_listener(e, families[i]);
        }
    }

    atomic_store_explicit(&e->worker_done, 1, memory_order_release);
    return NULL;
}

static void close_runtime_sockets(suite_dns_engine *e) {
    pthread_mutex_lock(&e->listener_lock);
    close_fd(&e->listener4);
    close_fd(&e->listener6);
    e->bound_port4 = 0;
    e->bound_port6 = 0;
    pthread_mutex_unlock(&e->listener_lock);

    for (size_t i = 0; i < SUITE_DNS_MAX_UPSTREAMS; ++i)
        close_fd(&e->upstream_fds[i]);
}

static suite_component_result dns_prepare(void *ctx) {
    suite_dns_engine *e = ctx;

    if (!e || e->worker_created) return SUITE_COMPONENT_COMPROMISED;

    if (e->config_ready) {
        suite_dns_config_release(&e->config);
        memset(&e->config, 0, sizeof(e->config));
        e->config_ready = 0;
    }

    e->config_fallback = 0;
    if (suite_dns_config_load_runtime_profile(
            &e->config, e->profile_path) != 0) {
        memset(&e->config, 0, sizeof(e->config));
        suite_dns_config_defaults(&e->config);
        e->config_fallback = 1;
    }

    e->config_ready = 1;
    e->state = SUITE_DNS_PREPARED;
    return SUITE_COMPONENT_OK;
}

static suite_component_result dns_start(void *ctx) {
    suite_dns_engine *e = ctx;

    if (!e || !e->config_ready || e->worker_created)
        return SUITE_COMPONENT_COMPROMISED;

    pthread_mutex_lock(&e->listener_lock);
    e->listener4 = -1;
    e->listener6 = -1;
    e->bound_port4 = 0;
    e->bound_port6 = 0;
    pthread_mutex_unlock(&e->listener_lock);
    e->retry4_at_ms = 0;
    e->retry6_at_ms = 0;
    for (size_t i = 0; i < SUITE_DNS_MAX_UPSTREAMS; ++i)
        e->upstream_fds[i] = -1;

    if (open_listener4(e) != 0) {
        close_runtime_sockets(e);
        e->state = SUITE_DNS_DEGRADED;
        return SUITE_COMPONENT_RETRYABLE;
    }

    (void)open_listener6(e);

    atomic_store_explicit(&e->worker_stop, 0, memory_order_release);
    atomic_store_explicit(&e->worker_done, 0, memory_order_release);

    if (pthread_create(&e->worker, NULL, dns_worker, e) != 0) {
        close_runtime_sockets(e);
        e->state = SUITE_DNS_DEGRADED;
        return SUITE_COMPONENT_FAILED_CLEAN;
    }

    e->worker_created = 1;
    e->state = SUITE_DNS_LISTENING;
    return SUITE_COMPONENT_OK;
}

static suite_component_result dns_verify(void *ctx) {
    suite_dns_engine *e = ctx;
    if (!e || !e->config_ready) return SUITE_COMPONENT_FAILED_CLEAN;

    if (!e->worker_created ||
        atomic_load_explicit(&e->worker_done, memory_order_acquire) ||
        listener_fd(e, AF_INET) < 0) {
        e->state = SUITE_DNS_DEGRADED;
        return SUITE_COMPONENT_RETRYABLE;
    }

    /*
     * The compiled mandatory policy is a safe protective fallback, but it is
     * not proof that the configured profile was honored. Keep serving the
     * mandatory masks, report DEGRADED, and let the bridge retry the profile.
     */
    if (e->config_fallback) {
        e->state = SUITE_DNS_DEGRADED;
        return SUITE_COMPONENT_RETRYABLE;
    }

    e->state = SUITE_DNS_VERIFIED;
    return SUITE_COMPONENT_OK;
}

static suite_component_result dns_tick(void *ctx) {
    return dns_verify(ctx);
}

static suite_component_result dns_stop(void *ctx) {
    suite_dns_engine *e = ctx;
    if (!e) return SUITE_COMPONENT_COMPROMISED;

    if (e->worker_created) {
        atomic_store_explicit(&e->worker_stop, 1, memory_order_release);
        if (pthread_join(e->worker, NULL) != 0)
            return SUITE_COMPONENT_COMPROMISED;
        e->worker_created = 0;
    }

    close_runtime_sockets(e);

    if (e->config_ready) {
        suite_dns_config_release(&e->config);
        memset(&e->config, 0, sizeof(e->config));
        e->config_ready = 0;
    }

    e->state = SUITE_DNS_STOPPED;
    return SUITE_COMPONENT_OK;
}

int suite_dns_engine_create(
    suite_dns_engine **out,
    const char *profile_path,
    uint16_t listen_port) {
    suite_dns_engine *e;

    if (!out) return -1;
    *out = NULL;

    e = calloc(1, sizeof(*e));
    if (!e) return -1;

    if (!profile_path) profile_path = SUITE_DNS_DEFAULT_PROFILE;
    if (strlen(profile_path) >= sizeof(e->profile_path)) {
        free(e);
        return -1;
    }

    (void)snprintf(e->profile_path, sizeof(e->profile_path), "%s", profile_path);
    e->requested_port = listen_port;
    if (pthread_mutex_init(&e->listener_lock, NULL) != 0) {
        free(e);
        return -1;
    }
    e->listener4 = -1;
    e->listener6 = -1;
    for (size_t i = 0; i < SUITE_DNS_MAX_UPSTREAMS; ++i)
        e->upstream_fds[i] = -1;
    e->state = SUITE_DNS_STOPPED;

    *out = e;
    return 0;
}

int suite_dns_engine_destroy(suite_dns_engine **engine) {
    suite_component_result stopped;
    if (!engine || !*engine) return 0;

    stopped = dns_stop(*engine);
    if (stopped != SUITE_COMPONENT_OK)
        return -1;

    if (pthread_mutex_destroy(&(*engine)->listener_lock) != 0)
        return -1;

    free(*engine);
    *engine = NULL;
    return 0;
}

suite_component_ops suite_dns_engine_component_ops(suite_dns_engine *engine) {
    return (suite_component_ops){
        .prepare = dns_prepare,
        .start = dns_start,
        .verify = dns_verify,
        .tick = dns_tick,
        .stop = dns_stop,
        .ctx = engine
    };
}

int suite_dns_engine_get_status(
    suite_dns_engine *e,
    suite_dns_status *out) {
    if (!e || !out) return -1;

    memset(out, 0, sizeof(*out));
    out->state = e->state;
    out->mandatory_rule_count = suite_dns_mandatory_count();
    out->dynamic_rule_count = e->config_ready ? e->config.rule_count : 0;
    out->exception_count = e->config_ready ? e->config.exception_count : 0;
    out->mandatory_duplicates_skipped =
        e->config_ready ? e->config.mandatory_duplicates_skipped : 0;

    pthread_mutex_lock(&e->listener_lock);
    out->bound_port4 = e->bound_port4;
    out->bound_port6 = e->bound_port6;
    out->ipv4_listener_active = e->listener4 >= 0;
    out->ipv6_listener_active = e->listener6 >= 0;
    pthread_mutex_unlock(&e->listener_lock);
    out->worker_alive = e->worker_created &&
        !atomic_load_explicit(&e->worker_done, memory_order_acquire);
    out->config_fallback = e->config_fallback;

    out->queries = atomic_load_explicit(&e->queries, memory_order_relaxed);
    out->local_responses =
        atomic_load_explicit(&e->local_responses, memory_order_relaxed);
    out->upstream_responses =
        atomic_load_explicit(&e->upstream_responses, memory_order_relaxed);
    out->servfail_responses =
        atomic_load_explicit(&e->servfail_responses, memory_order_relaxed);
    out->dropped_packets =
        atomic_load_explicit(&e->dropped_packets, memory_order_relaxed);
    return 0;
}
