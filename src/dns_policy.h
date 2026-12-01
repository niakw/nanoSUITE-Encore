#ifndef NANOSUITE_DNS_POLICY_H
#define NANOSUITE_DNS_POLICY_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SUITE_DNS_MAX_DOMAIN 256u

size_t suite_dns_mandatory_count(void);
const char *suite_dns_mandatory_mask(size_t index);
int suite_dns_mandatory_match(const char *domain);

#ifdef __cplusplus
}
#endif

#endif
