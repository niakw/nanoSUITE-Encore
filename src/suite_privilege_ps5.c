#include "suite_privilege_ps5.h"

#include <ps5/kernel.h>
#include <sys/types.h>
#include <unistd.h>

int suite_ps5_prepare_network_privileges(void) {
    return kernel_set_ucred_authid(
        getpid(),
        SUITE_PS5_PRIVILEGED_AUTHID);
}
