#include "suite_privilege_ps5.h"

#include <ps5/kernel.h>
#include <sys/types.h>
#include <unistd.h>

suite_authid_observation suite_ps5_inspect_authid(
    uint64_t *observed_authid) {
    uint64_t current = kernel_get_ucred_authid(getpid());

    if (observed_authid)
        *observed_authid = current;

    if (current == 0)
        return SUITE_AUTHID_UNPROVEN;

    return current == SUITE_PS5_REFERENCE_AUTHID
        ? SUITE_AUTHID_REFERENCE_MATCH
        : SUITE_AUTHID_DIFFERENT;
}

const char *suite_authid_observation_name(
    suite_authid_observation observation) {
    switch (observation) {
    case SUITE_AUTHID_REFERENCE_MATCH: return "REFERENCE_MATCH";
    case SUITE_AUTHID_DIFFERENT: return "DIFFERENT";
    case SUITE_AUTHID_UNPROVEN: return "UNPROVEN";
    default: return "UNKNOWN";
    }
}
