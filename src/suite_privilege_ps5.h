#ifndef NANOSUITE_PRIVILEGE_PS5_H
#define NANOSUITE_PRIVILEGE_PS5_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SUITE_PS5_REFERENCE_AUTHID UINT64_C(0x4801000000000013)

typedef enum {
    SUITE_AUTHID_REFERENCE_MATCH = 0,
    SUITE_AUTHID_DIFFERENT = 1,
    SUITE_AUTHID_UNPROVEN = -1
} suite_authid_observation;

/*
 * Read the process AuthID for diagnostics only. This function never mutates
 * process credentials and its result is not DNS admission authority.
 *
 * DNS capability is proven by the actual listener/bind path.
 */
suite_authid_observation suite_ps5_inspect_authid(uint64_t *observed_authid);

const char *suite_authid_observation_name(
    suite_authid_observation observation);

#ifdef __cplusplus
}
#endif

#endif
