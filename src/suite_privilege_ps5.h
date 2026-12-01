#ifndef NANOSUITE_PRIVILEGE_PS5_H
#define NANOSUITE_PRIVILEGE_PS5_H

#ifdef __cplusplus
extern "C" {
#endif

#define SUITE_PS5_PRIVILEGED_AUTHID 0x4801000000000013L

int suite_ps5_prepare_network_privileges(void);

#ifdef __cplusplus
}
#endif

#endif
