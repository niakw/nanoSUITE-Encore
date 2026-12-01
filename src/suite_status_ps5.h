#ifndef NANOSUITE_STATUS_PS5_H
#define NANOSUITE_STATUS_PS5_H

#include "suite_status_wire.h"
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint64_t boot_sec;
    uint64_t boot_usec;
    uint32_t heartbeat_ms;
    char directory[192];
    char filename[48];
} suite_status_ps5_context;

int suite_status_ps5_init(
    suite_status_ps5_context *ctx,
    const char *directory,
    const char *filename,
    uint64_t boot_sec,
    uint64_t boot_usec,
    uint32_t heartbeat_ms);

int suite_status_ps5_publish(
    const suite_status_ps5_context *ctx,
    const suite_status_record *record);

void suite_status_ps5_remove(const suite_status_ps5_context *ctx);

#ifdef __cplusplus
}
#endif

#endif
