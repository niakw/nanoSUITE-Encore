#ifndef NANOSUITE_STATUS_WIRE_H
#define NANOSUITE_STATUS_WIRE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SUITE_STATUS_WIRE_SIZE 80u
#define SUITE_STATUS_SCHEMA_VERSION 1u

#define SUITE_STATUS_FLAG_DNS_ENABLED 0x00000001u
#define SUITE_STATUS_FLAG_DNS_WORKER  0x00000002u
#define SUITE_STATUS_FLAG_DNS_IPV4    0x00000004u
#define SUITE_STATUS_FLAG_DNS_IPV6    0x00000008u
#define SUITE_STATUS_FLAG_DNS_CONFIG_FALLBACK 0x00000010u
#define SUITE_STATUS_FLAG_KNOWN_MASK ( \
    SUITE_STATUS_FLAG_DNS_ENABLED | \
    SUITE_STATUS_FLAG_DNS_WORKER | \
    SUITE_STATUS_FLAG_DNS_IPV4 | \
    SUITE_STATUS_FLAG_DNS_IPV6 | \
    SUITE_STATUS_FLAG_DNS_CONFIG_FALLBACK)

/*
 * Firewall state/policy values are part of the public nanoSUITE status wire.
 * The PS5 integration adds compile-time assertions against the pinned
 * nanoFIREWALL enums so these values cannot silently drift.
 */
#define SUITE_STATUS_FIREWALL_STATE_OBSERVE     0u
#define SUITE_STATUS_FIREWALL_STATE_APPLYING    1u
#define SUITE_STATUS_FIREWALL_STATE_VERIFYING   2u
#define SUITE_STATUS_FIREWALL_STATE_VERIFIED    3u
#define SUITE_STATUS_FIREWALL_STATE_RESTORING   4u
#define SUITE_STATUS_FIREWALL_STATE_RESTORED    5u
#define SUITE_STATUS_FIREWALL_STATE_DEGRADED    6u

#define SUITE_STATUS_FIREWALL_ASSURANCE_NONE                0u
#define SUITE_STATUS_FIREWALL_ASSURANCE_ROUTE_ISOLATION_V1  1u
#define SUITE_STATUS_FIREWALL_ASSURANCE_PACKET_FILTER_V1    2u
#define SUITE_STATUS_FIREWALL_ASSURANCE_NATIVE_SELECTIVE_V1 3u

typedef enum {
    SUITE_STATUS_STARTING = 0,
    SUITE_STATUS_VERIFIED = 1,
    SUITE_STATUS_DEGRADED_DNS = 2,
    SUITE_STATUS_DEGRADED_FIREWALL = 3,
    SUITE_STATUS_COMPROMISED = 4
} suite_status_global_state;

typedef enum {
    SUITE_STATUS_DNS_DISABLED = 0,
    SUITE_STATUS_DNS_VERIFIED = 1,
    SUITE_STATUS_DNS_DEGRADED = 2,
    SUITE_STATUS_DNS_COMPROMISED = 3
} suite_status_dns_state;

typedef struct {
    uint64_t boot_sec;
    uint64_t boot_usec;
    uint32_t writer_pid;

    suite_status_global_state global_state;
    uint8_t firewall_state;
    uint8_t firewall_assurance;
    suite_status_dns_state dns_state;

    uint64_t monotonic_ms;
    uint64_t sequence;
    uint32_t heartbeat_ms;
    uint32_t flags;

    uint64_t dns_queries;
    uint64_t dns_local_responses;
} suite_status_record;

typedef enum {
    SUITE_STATUS_OK = 0,
    SUITE_STATUS_BAD_SIZE,
    SUITE_STATUS_BAD_MAGIC,
    SUITE_STATUS_BAD_VERSION,
    SUITE_STATUS_BAD_CHECKSUM,
    SUITE_STATUS_BAD_RESERVED,
    SUITE_STATUS_BAD_BOOT_TIME,
    SUITE_STATUS_BAD_PID,
    SUITE_STATUS_BAD_GLOBAL_STATE,
    SUITE_STATUS_BAD_FIREWALL_STATE,
    SUITE_STATUS_BAD_FIREWALL_ASSURANCE,
    SUITE_STATUS_BAD_DNS_STATE,
    SUITE_STATUS_BAD_COMBINATION,
    SUITE_STATUS_BAD_HEARTBEAT,
    SUITE_STATUS_BAD_SEQUENCE,
    SUITE_STATUS_WRONG_BOOT,
    SUITE_STATUS_DEAD_WRITER,
    SUITE_STATUS_REPLAYED_SEQUENCE,
    SUITE_STATUS_TIME_WENT_BACKWARDS,
    SUITE_STATUS_STALE
} suite_status_result;

suite_status_result suite_status_encode(
    const suite_status_record *record,
    uint8_t out[SUITE_STATUS_WIRE_SIZE]);

suite_status_result suite_status_decode(
    const uint8_t *wire,
    size_t length,
    suite_status_record *record);

typedef int (*suite_status_pid_alive_fn)(void *ctx, uint32_t pid);

suite_status_result suite_status_validate(
    const uint8_t *wire,
    size_t length,
    uint64_t current_boot_sec,
    uint64_t current_boot_usec,
    uint64_t current_monotonic_ms,
    uint64_t max_age_ms,
    uint64_t previous_sequence,
    suite_status_pid_alive_fn pid_alive,
    void *pid_ctx,
    suite_status_record *record);

const char *suite_status_result_name(suite_status_result result);

#ifdef __cplusplus
}
#endif

#endif
