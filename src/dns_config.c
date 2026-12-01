#define _POSIX_C_SOURCE 200809L
#include "dns_config.h"
#include "dns_mask.h"
#include "dns_policy.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#define INITIAL_RULE_CAPACITY 16u
#define INITIAL_EXCEPTION_CAPACITY 8u
#define LINE_CAPACITY 512u

static char *ltrim(char *s) {
    while (*s && isspace((unsigned char)*s)) ++s;
    return s;
}

static void rtrim(char *s) {
    size_t len = strlen(s);
    while (len > 0 && isspace((unsigned char)s[len - 1]))
        s[--len] = '\0';
}

static char *trim(char *s) {
    s = ltrim(s);
    rtrim(s);
    return s;
}

static void strip_inline_comment(char *s) {
    char *hash = strchr(s, '#');
    char *semi = strchr(s, ';');
    char *cut = NULL;

    if (hash && semi) cut = hash < semi ? hash : semi;
    else if (hash) cut = hash;
    else if (semi) cut = semi;

    if (cut) {
        *cut = '\0';
        rtrim(s);
    }
}

static void normalize_domain(const char *input, char *output, size_t output_size) {
    size_t out = 0;
    if (!input || !output || output_size == 0) return;

    for (; *input != '\0' && out + 1 < output_size; ++input)
        output[out++] = (char)tolower((unsigned char)*input);

    while (out > 0 && output[out - 1] == '.') --out;
    output[out] = '\0';
}

static int parse_int_strict(const char *text, int *value) {
    char *end = NULL;
    long parsed;

    errno = 0;
    parsed = strtol(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0' ||
        parsed < INT_MIN || parsed > INT_MAX)
        return -1;

    *value = (int)parsed;
    return 0;
}

static int set_bind4(suite_dns_config *cfg, const char *ip) {
    struct in_addr parsed;

    if (!cfg || !ip || inet_pton(AF_INET, ip, &parsed) != 1) return -1;
    if ((ntohl(parsed.s_addr) & 0xff000000u) != 0x7f000000u) return -1;

    cfg->bind_addr = parsed;
    (void)snprintf(cfg->bind_text, sizeof(cfg->bind_text), "%s", ip);
    return 0;
}

static int set_bind6(suite_dns_config *cfg, const char *ip) {
    struct in6_addr parsed;

    if (!cfg || !ip || inet_pton(AF_INET6, ip, &parsed) != 1) return -1;
    if (!IN6_IS_ADDR_LOOPBACK(&parsed)) return -1;

    cfg->bind6_addr = parsed;
    cfg->bind6_enabled = 1;
    (void)snprintf(cfg->bind6_text, sizeof(cfg->bind6_text), "%s", ip);
    return 0;
}

static void disable_bind6(suite_dns_config *cfg) {
    cfg->bind6_enabled = 0;
    memset(&cfg->bind6_addr, 0, sizeof(cfg->bind6_addr));
    (void)snprintf(cfg->bind6_text, sizeof(cfg->bind6_text), "off");
}

static int disabled_value(const char *value) {
    return !strcasecmp(value, "off") ||
           !strcasecmp(value, "disabled") ||
           !strcasecmp(value, "none") ||
           !strcasecmp(value, "no") ||
           !strcasecmp(value, "false") ||
           !strcmp(value, "0");
}

static int add_upstream(suite_dns_config *cfg, const char *ip) {
    suite_dns_upstream *upstream;
    struct in_addr parsed;

    if (!cfg || !ip || inet_pton(AF_INET, ip, &parsed) != 1) return -1;
    if (cfg->upstream_count >= SUITE_DNS_MAX_UPSTREAMS) return -1;

    for (size_t i = 0; i < cfg->upstream_count; ++i) {
        if (cfg->upstreams[i].addr.s_addr == parsed.s_addr) return -1;
    }

    upstream = &cfg->upstreams[cfg->upstream_count];
    upstream->addr = parsed;
    (void)snprintf(upstream->text, sizeof(upstream->text), "%s", ip);
    cfg->upstream_count++;
    return 0;
}

static void default_upstreams(suite_dns_config *cfg) {
    cfg->upstream_count = 0;
    (void)add_upstream(cfg, "76.76.2.0");
    (void)add_upstream(cfg, "76.76.10.0");
    (void)add_upstream(cfg, "94.140.14.140");
    (void)add_upstream(cfg, "94.140.14.141");
}

void suite_dns_config_release(suite_dns_config *cfg) {
    if (!cfg) return;
    free(cfg->rules);
    cfg->rules = NULL;
    cfg->rule_count = 0;
    cfg->rule_capacity = 0;

    free(cfg->exceptions);
    cfg->exceptions = NULL;
    cfg->exception_count = 0;
    cfg->exception_capacity = 0;
}

void suite_dns_config_defaults(suite_dns_config *cfg) {
    if (!cfg) return;
    suite_dns_config_release(cfg);
    memset(cfg, 0, sizeof(*cfg));
    cfg->timeout_ms = SUITE_DNS_DEFAULT_TIMEOUT_MS;
    (void)set_bind4(cfg, "127.0.0.1");
    (void)set_bind6(cfg, "::1");
    default_upstreams(cfg);
}

static int mandatory_mask_exact(const char *mask) {
    size_t count = suite_dns_mandatory_count();
    for (size_t i = 0; i < count; ++i) {
        const char *mandatory = suite_dns_mandatory_mask(i);
        if (mandatory && strcmp(mask, mandatory) == 0) return 1;
    }
    return 0;
}

static int add_rule(suite_dns_config *cfg, const char *mask, const char *ip) {
    char normalized[SUITE_DNS_MAX_DOMAIN];
    suite_dns_override *rule;
    struct in_addr parsed;

    if (!cfg || !mask || !ip) return -1;
    if (strlen(mask) >= SUITE_DNS_MAX_DOMAIN) return -1;

    normalize_domain(mask, normalized, sizeof(normalized));
    if (!normalized[0]) return -1;
    if (inet_pton(AF_INET, ip, &parsed) != 1) return -1;

    /*
     * The standard 4096 profile repeats mandatory compiled masks as the
     * validated IPv4 unspecified address. Compare parsed network data, never
     * raw user-controlled text, before removing this exact redundant deny.
     */
    if (parsed.s_addr == htonl(INADDR_ANY) &&
        mandatory_mask_exact(normalized)) {
        cfg->mandatory_duplicates_skipped++;
        return 0;
    }
    for (size_t i = 0; i < cfg->rule_count; ++i) {
        if (strcmp(cfg->rules[i].mask, normalized) == 0) return -1;
    }

    if (cfg->rule_count >= SUITE_DNS_MAX_RULES) return -1;

    if (cfg->rule_count == cfg->rule_capacity) {
        size_t next = cfg->rule_capacity == 0
            ? INITIAL_RULE_CAPACITY
            : cfg->rule_capacity * 2u;
        suite_dns_override *grown;

        if (next < cfg->rule_capacity ||
            next > SIZE_MAX / sizeof(*cfg->rules))
            return -1;
        if (next > SUITE_DNS_MAX_RULES) next = SUITE_DNS_MAX_RULES;

        grown = realloc(cfg->rules, next * sizeof(*cfg->rules));
        if (!grown) return -1;
        cfg->rules = grown;
        cfg->rule_capacity = next;
    }

    rule = &cfg->rules[cfg->rule_count];
    rule->addr = parsed;

    (void)snprintf(rule->mask, sizeof(rule->mask), "%s", normalized);
    (void)snprintf(rule->text, sizeof(rule->text), "%s", ip);
    cfg->rule_count++;
    return 0;
}

static int add_exception(suite_dns_config *cfg, const char *mask) {
    suite_dns_exception *rule;
    char normalized[SUITE_DNS_MAX_DOMAIN];

    if (!cfg || !mask || strlen(mask) >= SUITE_DNS_MAX_DOMAIN) return -1;
    if (cfg->exception_count >= SUITE_DNS_MAX_EXCEPTIONS) return -1;

    normalize_domain(mask, normalized, sizeof(normalized));

    /*
     * An exception matching mandatory policy can never win. Skip it instead
     * of carrying misleading dead configuration into the integrated runtime.
     */
    if (!normalized[0]) return -1;
    if (mandatory_mask_exact(normalized)) return 0;

    for (size_t i = 0; i < cfg->exception_count; ++i) {
        if (strcmp(cfg->exceptions[i].mask, normalized) == 0) return -1;
    }

    if (cfg->exception_count == cfg->exception_capacity) {
        size_t next = cfg->exception_capacity == 0
            ? INITIAL_EXCEPTION_CAPACITY
            : cfg->exception_capacity * 2u;
        suite_dns_exception *grown;

        if (next < cfg->exception_capacity ||
            next > SIZE_MAX / sizeof(*cfg->exceptions))
            return -1;
        if (next > SUITE_DNS_MAX_EXCEPTIONS) next = SUITE_DNS_MAX_EXCEPTIONS;

        grown = realloc(cfg->exceptions, next * sizeof(*cfg->exceptions));
        if (!grown) return -1;
        cfg->exceptions = grown;
        cfg->exception_capacity = next;
    }

    rule = &cfg->exceptions[cfg->exception_count];
    (void)snprintf(rule->mask, sizeof(rule->mask), "%s", normalized);
    cfg->exception_count++;
    return 0;
}

static int parse_buffer(suite_dns_config *cfg, char *buffer) {
    enum {
        SECTION_NONE = 0,
        SECTION_GENERAL,
        SECTION_UPSTREAM,
        SECTION_OVERRIDES,
        SECTION_EXCEPTIONS
    } section = SECTION_NONE;
    int replace_upstreams = 0;
    int seen_debug = 0;
    int seen_quiet = 0;
    int seen_bind4 = 0;
    int seen_bind6 = 0;
    int seen_log = 0;
    int seen_timeout = 0;
    char *save = NULL;
    char *line;

    cfg->rule_count = 0;
    cfg->exception_count = 0;
    cfg->mandatory_duplicates_skipped = 0;

    for (line = strtok_r(buffer, "\n", &save);
         line != NULL;
         line = strtok_r(NULL, "\n", &save)) {
        char *s = trim(line);
        char *eq;
        char *key;
        char *value;

        if (*s == '\0' || *s == '#' || *s == ';') continue;

        if (*s == '[') {
            char *end = strchr(s, ']');
            char *after;
            if (!end) return -1;

            after = trim(end + 1);
            if (*after != '\0') return -1;

            *end = '\0';
            s = trim(s + 1);
            if (!*s) return -1;

            if (!strcasecmp(s, "general") || !strcasecmp(s, "settings"))
                section = SECTION_GENERAL;
            else if (!strcasecmp(s, "upstream") || !strcasecmp(s, "upstreams"))
                section = SECTION_UPSTREAM;
            else if (!strcasecmp(s, "override") || !strcasecmp(s, "overrides"))
                section = SECTION_OVERRIDES;
            else if (!strcasecmp(s, "exception") || !strcasecmp(s, "exceptions"))
                section = SECTION_EXCEPTIONS;
            else
                return -1;
            continue;
        }

        strip_inline_comment(s);
        if (*s == '\0') continue;

        if (section == SECTION_EXCEPTIONS) {
            if (strchr(s, '=') != NULL) return -1;
            key = trim(s);
            if (!*key || add_exception(cfg, key) != 0) return -1;
            continue;
        }

        eq = strchr(s, '=');
        if (!eq) return -1;
        *eq = '\0';
        key = trim(s);
        value = trim(eq + 1);
        if (!*key || !*value) return -1;

        if (section == SECTION_GENERAL || section == SECTION_NONE) {
            if (!strcasecmp(key, "log")) {
                /*
                 * The integrated runtime owns one central log. The key is
                 * accepted as profile metadata for nanoDNS compatibility but
                 * never opens a second file.
                 */
                if (seen_log) return -1;
                seen_log = 1;
            } else if (!strcasecmp(key, "debug")) {
                int parsed;
                if (seen_debug || parse_int_strict(value, &parsed) != 0 ||
                    (parsed != 0 && parsed != 1))
                    return -1;
                seen_debug = 1;
                cfg->debug_enabled = parsed;
            } else if (!strcasecmp(key, "quiet")) {
                int parsed;
                if (seen_quiet || parse_int_strict(value, &parsed) != 0 ||
                    (parsed != 0 && parsed != 1))
                    return -1;
                seen_quiet = 1;
                cfg->quiet_enabled = parsed;
            } else if (!strcasecmp(key, "bind")) {
                if (seen_bind4 || set_bind4(cfg, value) != 0) return -1;
                seen_bind4 = 1;
            } else if (!strcasecmp(key, "bind6")) {
                if (seen_bind6) return -1;
                if (disabled_value(value)) disable_bind6(cfg);
                else if (set_bind6(cfg, value) != 0) return -1;
                seen_bind6 = 1;
            } else {
                return -1;
            }
        } else if (section == SECTION_UPSTREAM) {
            if (!strcasecmp(key, "server") || !strcasecmp(key, "dns")) {
                struct in_addr tmp;
                if (inet_pton(AF_INET, value, &tmp) != 1) return -1;
                if (!replace_upstreams) {
                    cfg->upstream_count = 0;
                    replace_upstreams = 1;
                }
                if (add_upstream(cfg, value) != 0) return -1;
            } else if (!strcasecmp(key, "timeout_ms")) {
                int parsed;
                if (seen_timeout ||
                    parse_int_strict(value, &parsed) != 0 ||
                    parsed < SUITE_DNS_MIN_TIMEOUT_MS ||
                    parsed > SUITE_DNS_MAX_TIMEOUT_MS)
                    return -1;
                seen_timeout = 1;
                cfg->timeout_ms = parsed;
            } else {
                return -1;
            }
        } else if (section == SECTION_OVERRIDES) {
            if (add_rule(cfg, key, value) != 0) return -1;
        } else {
            return -1;
        }
    }

    if (cfg->upstream_count == 0) default_upstreams(cfg);
    return 0;
}

int suite_dns_config_parse_text(
    suite_dns_config *cfg,
    const char *text,
    size_t text_len) {
    char *buffer;
    int rc;

    if (!cfg || !text || text_len > SUITE_DNS_MAX_CONFIG_BYTES ||
        memchr(text, '\0', text_len) != NULL)
        return -1;

    suite_dns_config_defaults(cfg);

    buffer = malloc(text_len + 1);
    if (!buffer) return -1;
    memcpy(buffer, text, text_len);
    buffer[text_len] = '\0';

    rc = parse_buffer(cfg, buffer);
    free(buffer);
    if (rc != 0) {
        suite_dns_config_release(cfg);
        suite_dns_config_defaults(cfg);
        return -1;
    }
    return 0;
}

static int suite_dns_config_load_fd(
    suite_dns_config *cfg,
    int fd) {
    struct stat st;
    char *buffer;
    size_t total = 0;
    int rc;

    if (!cfg || fd < 0) {
        if (fd >= 0) (void)close(fd);
        return -1;
    }

    if (fstat(fd, &st) != 0 ||
        !S_ISREG(st.st_mode) ||
        st.st_nlink != 1 ||
        st.st_size < 0 ||
        (uintmax_t)st.st_size > SUITE_DNS_MAX_CONFIG_BYTES) {
        int saved = errno ? errno : EINVAL;
        (void)close(fd);
        errno = saved;
        return -1;
    }

    size_t expected = (size_t)st.st_size;
    buffer = malloc(expected + 1);
    if (!buffer) {
        (void)close(fd);
        return -1;
    }

    while (total < expected) {
        ssize_t n = read(fd, buffer + total, expected - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            int saved = errno;
            free(buffer);
            (void)close(fd);
            errno = saved;
            return -1;
        }
        if (n == 0) {
            free(buffer);
            (void)close(fd);
            errno = EIO;
            return -1;
        }
        total += (size_t)n;
    }

    {
        char extra;
        ssize_t tail;
        do {
            tail = read(fd, &extra, 1);
        } while (tail < 0 && errno == EINTR);

        int saved = tail < 0 ? errno : 0;
        if (close(fd) != 0 && tail == 0) {
            tail = -1;
            saved = errno;
        }
        if (tail != 0) {
            free(buffer);
            errno = saved ? saved : EFBIG;
            return -1;
        }
    }

    buffer[expected] = '\0';
    rc = suite_dns_config_parse_text(cfg, buffer, expected);
    free(buffer);
    return rc;
}

int suite_dns_config_load_file(
    suite_dns_config *cfg,
    const char *path) {
    int fd;

    if (!cfg || !path) return -1;
    fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return -1;
    return suite_dns_config_load_fd(cfg, fd);
}

int suite_dns_config_load_runtime_profile(
    suite_dns_config *cfg,
    const char *path) {
    static const char runtime_root[] = "/data/nanosuite";
    static const char canonical_path[] =
        "/data/nanosuite/nanodns4096.ini";
    static const char canonical_name[] = "nanodns4096.ini";
    int dfd = -1;
    int fd = -1;
    struct stat st;

    if (!cfg || !path) return -1;

#ifdef NANOSUITE_HOST_TEST
    if (strcmp(path, canonical_path) != 0)
        return suite_dns_config_load_file(cfg, path);
#endif

    if (strcmp(path, canonical_path) != 0) {
        errno = EINVAL;
        return -1;
    }

    dfd = open(runtime_root, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    if (dfd < 0) return -1;
    if (fstat(dfd, &st) != 0 || !S_ISDIR(st.st_mode)) {
        int saved = errno ? errno : ENOTDIR;
        (void)close(dfd);
        errno = saved;
        return -1;
    }

    fd = openat(
        dfd, canonical_name,
        O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) {
        int saved = errno;
        (void)close(dfd);
        errno = saved;
        return -1;
    }
    if (close(dfd) != 0) {
        int saved = errno;
        (void)close(fd);
        errno = saved;
        return -1;
    }

    return suite_dns_config_load_fd(cfg, fd);
}

int suite_dns_config_domain_is_excepted(
    const suite_dns_config *cfg,
    const char *domain) {
    if (!cfg || !domain) return 0;
    if (suite_dns_mandatory_match(domain)) return 0;

    for (size_t i = 0; i < cfg->exception_count; ++i) {
        if (domain_mask_match(cfg->exceptions[i].mask, domain)) return 1;
    }
    return 0;
}

const suite_dns_override *suite_dns_config_find_override(
    const suite_dns_config *cfg,
    const char *domain) {
    if (!cfg || !domain || suite_dns_mandatory_match(domain)) return NULL;
    if (suite_dns_config_domain_is_excepted(cfg, domain)) return NULL;

    for (size_t i = 0; i < cfg->rule_count; ++i) {
        if (domain_mask_match(cfg->rules[i].mask, domain))
            return &cfg->rules[i];
    }
    return NULL;
}
