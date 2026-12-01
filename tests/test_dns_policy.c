#include "../src/dns_policy.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    assert(suite_dns_mandatory_count() == 1719u);
    assert(suite_dns_mandatory_mask(0) != NULL);
    assert(strcmp(suite_dns_mandatory_mask(0), "*playstation*") == 0);
    assert(suite_dns_mandatory_mask(1719u) == NULL);

    assert(suite_dns_mandatory_match("playstation.com"));
    assert(suite_dns_mandatory_match("WWW.PLAYSTATION.COM."));
    assert(suite_dns_mandatory_match("api.sony.example"));
    assert(suite_dns_mandatory_match("epicgames.com"));
    assert(suite_dns_mandatory_match("foo.epicgames.com"));

    assert(!suite_dns_mandatory_match("example.org"));
    assert(!suite_dns_mandatory_match(""));
    assert(!suite_dns_mandatory_match(NULL));

    puts("dns policy tests: OK");
    return 0;
}
