#ifndef NANOSUITE_PRIVILEGE_PS5_H
#define NANOSUITE_PRIVILEGE_PS5_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SUITE_PS5_PRIVILEGED_AUTHID UINT64_C(0x4801000000000013)

/*
 * Verify, but never mutate, the process AuthID.
 *
 * Returns:
 *   0  current process already has the required jailbreak AuthID;
 *   1  a different non-zero AuthID is present;
 *  -1  the AuthID could not be read/proven.
 *
 * observed_authid may be NULL.
 */
int suite_ps5_verify_network_privileges(uint64_t *observed_authid);

#ifdef __cplusplus
}
#endif

#endif
