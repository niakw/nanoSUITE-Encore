#include "dns_policy.h"
#include "dns_mask.h"

#include <ctype.h>
#include <stddef.h>

#include "generated/dns_mandatory_masks.inc"

static void normalize_domain(const char *input, char *output, size_t output_size) {
    size_t out = 0;
    if (!input || !output || output_size == 0) return;

    for (; *input != '\0' && out + 1 < output_size; ++input)
        output[out++] = (char)tolower((unsigned char)*input);

    while (out > 0 && output[out - 1] == '.') --out;
    output[out] = '\0';
}

size_t suite_dns_mandatory_count(void) {
    return SUITE_DNS_MANDATORY_COUNT;
}

const char *suite_dns_mandatory_mask(size_t index) {
    if (index >= SUITE_DNS_MANDATORY_COUNT) return NULL;
    return suite_dns_mandatory_masks[index];
}

int suite_dns_mandatory_match(const char *domain) {
    char normalized[SUITE_DNS_MAX_DOMAIN];

    if (!domain || !*domain) return 0;
    normalize_domain(domain, normalized, sizeof(normalized));
    if (!normalized[0]) return 0;

    for (size_t i = 0; i < SUITE_DNS_MANDATORY_COUNT; ++i) {
        if (domain_mask_match(suite_dns_mandatory_masks[i], normalized))
            return 1;
    }
    return 0;
}
