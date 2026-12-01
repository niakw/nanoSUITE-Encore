#include "suite_privilege_ps5.h"

#include <ps5/kernel.h>
#include <sys/types.h>
#include <unistd.h>

int suite_ps5_verify_network_privileges(uint64_t *observed_authid) {
    uint64_t current = kernel_get_ucred_authid(getpid());

    if (observed_authid)
        *observed_authid = current;

    if (current == 0)
        return -1;

    return current == SUITE_PS5_PRIVILEGED_AUTHID ? 0 : 1;
}
