#ifndef NANOSUITE_CONFIG_H
#define NANOSUITE_CONFIG_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SUITE_CONFIG_PATH "/data/nanosuite/nanosuite.ini"
#define SUITE_CONFIG_MAX_BYTES (64u * 1024u)
#define SUITE_CONFIG_MAX_INTERFACES 4u
#define SUITE_CONFIG_INTERFACE_MAX 15u
#define SUITE_CONFIG_PROFILE_MAX 255u
#define SUITE_DNS_CANONICAL_PROFILE "/data/nanosuite/nanodns4096.ini"

typedef struct {
    char firewall_mode[32];
    uint32_t reconcile_ms;
    uint8_t firewall_debug;
    uint8_t block_wan;
    char lan_interfaces[SUITE_CONFIG_MAX_INTERFACES]
                           [SUITE_CONFIG_INTERFACE_MAX + 1u];
    size_t trusted_interface_count;

    uint8_t dns_enabled;
    char dns_profile[SUITE_CONFIG_PROFILE_MAX + 1u];
} suite_config;

typedef enum {
    SUITE_CONFIG_OK = 0,
    SUITE_CONFIG_IO,
    SUITE_CONFIG_TOO_LARGE,
    SUITE_CONFIG_SYNTAX,
    SUITE_CONFIG_UNKNOWN_SECTION,
    SUITE_CONFIG_UNKNOWN_KEY,
    SUITE_CONFIG_DUPLICATE_SECTION,
    SUITE_CONFIG_DUPLICATE_KEY,
    SUITE_CONFIG_BAD_VALUE,
    SUITE_CONFIG_BAD_INTERFACE,
    SUITE_CONFIG_DUPLICATE_INTERFACE,
    SUITE_CONFIG_TOO_MANY_INTERFACES,
    SUITE_CONFIG_MISSING_REQUIRED,
    SUITE_CONFIG_PROJECTION_FAILED
} suite_config_result;

void suite_config_defaults(suite_config *config);

suite_config_result suite_config_parse(
    const char *text,
    size_t length,
    suite_config *config);

suite_config_result suite_config_load_file(
    const char *path,
    suite_config *config);

suite_config_result suite_config_render_firewall(
    const suite_config *config,
    char *out,
    size_t out_capacity,
    size_t *out_length);

suite_config_result suite_config_write_firewall_projection(
    const suite_config *config,
    const char *directory,
    const char *filename);

const char *suite_config_result_name(suite_config_result result);

#ifdef __cplusplus
}
#endif

#endif
