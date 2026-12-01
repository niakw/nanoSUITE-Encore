#ifndef NANOSUITE_DNS_CONFIG_H
#define NANOSUITE_DNS_CONFIG_H

#include <netinet/in.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SUITE_DNS_MAX_UPSTREAMS 8u
#define SUITE_DNS_MAX_RULES 4096u
#define SUITE_DNS_MAX_EXCEPTIONS 4096u
#define SUITE_DNS_MAX_DOMAIN 256u
#define SUITE_DNS_MAX_CONFIG_BYTES (4u * 1024u * 1024u)
#define SUITE_DNS_DEFAULT_TIMEOUT_MS 1500
#define SUITE_DNS_MIN_TIMEOUT_MS 50
#define SUITE_DNS_MAX_TIMEOUT_MS 2000

typedef struct {
    struct in_addr addr;
    char text[INET_ADDRSTRLEN];
} suite_dns_upstream;

typedef struct {
    char mask[SUITE_DNS_MAX_DOMAIN];
    struct in_addr addr;
    char text[INET_ADDRSTRLEN];
} suite_dns_override;

typedef struct {
    char mask[SUITE_DNS_MAX_DOMAIN];
} suite_dns_exception;

typedef struct {
    suite_dns_upstream upstreams[SUITE_DNS_MAX_UPSTREAMS];
    size_t upstream_count;

    suite_dns_override *rules;
    size_t rule_count;
    size_t rule_capacity;

    suite_dns_exception *exceptions;
    size_t exception_count;
    size_t exception_capacity;

    int timeout_ms;
    int debug_enabled;
    int quiet_enabled;

    struct in_addr bind_addr;
    char bind_text[INET_ADDRSTRLEN];

    int bind6_enabled;
    struct in6_addr bind6_addr;
    char bind6_text[INET6_ADDRSTRLEN];

    size_t mandatory_duplicates_skipped;
} suite_dns_config;

void suite_dns_config_defaults(suite_dns_config *cfg);
void suite_dns_config_release(suite_dns_config *cfg);

int suite_dns_config_parse_text(
    suite_dns_config *cfg,
    const char *text,
    size_t text_len);

int suite_dns_config_load_file(
    suite_dns_config *cfg,
    const char *path);

/* PS5 runtime loader: fixed root and canonical shipped profile. */
int suite_dns_config_load_runtime_profile(
    suite_dns_config *cfg,
    const char *path);

int suite_dns_config_domain_is_excepted(
    const suite_dns_config *cfg,
    const char *domain);

const suite_dns_override *suite_dns_config_find_override(
    const suite_dns_config *cfg,
    const char *domain);

#ifdef __cplusplus
}
#endif

#endif
