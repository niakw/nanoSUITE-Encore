#define _POSIX_C_SOURCE 200809L
#include "../src/dns_config.h"
#include "../src/dns_policy.h"

#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void test_defaults(void) {
    suite_dns_config cfg = {0};
    suite_dns_config_defaults(&cfg);
    assert(cfg.upstream_count == 4);
    assert(strcmp(cfg.upstreams[0].text, "76.76.2.0") == 0);
    assert(strcmp(cfg.bind_text, "127.0.0.1") == 0);
    assert(cfg.bind6_enabled);
    assert(strcmp(cfg.bind6_text, "::1") == 0);
    assert(cfg.timeout_ms == 1500);
    suite_dns_config_release(&cfg);
}

static void test_custom_profile(void) {
    static const char text[] =
        "[general]\n"
        "debug=1\n"
        "quiet=1\n"
        "bind=127.0.0.2\n"
        "bind6=off\n"
        "[upstream]\n"
        "server=1.1.1.1\n"
        "server=8.8.8.8\n"
        "timeout_ms=900\n"
        "[overrides]\n"
        "example.org=10.20.30.40\n"
        "*.custom.test=0.0.0.0\n"
        "*playstation*=0.0.0.0\n"
        "[exceptions]\n"
        "allowed.custom.test\n"
        "*sony*\n";

    suite_dns_config cfg = {0};
    assert(suite_dns_config_parse_text(&cfg, text, sizeof(text) - 1) == 0);
    assert(cfg.debug_enabled);
    assert(cfg.quiet_enabled);
    assert(strcmp(cfg.bind_text, "127.0.0.2") == 0);
    assert(!cfg.bind6_enabled);
    assert(cfg.upstream_count == 2);
    assert(strcmp(cfg.upstreams[0].text, "1.1.1.1") == 0);
    assert(cfg.timeout_ms == 900);

    assert(cfg.mandatory_duplicates_skipped == 1);
    assert(cfg.rule_count == 2);
    assert(cfg.exception_count == 1);

    const suite_dns_override *r =
        suite_dns_config_find_override(&cfg, "example.org");
    assert(r && strcmp(r->text, "10.20.30.40") == 0);

    r = suite_dns_config_find_override(&cfg, "foo.custom.test");
    assert(r && strcmp(r->text, "0.0.0.0") == 0);

    assert(suite_dns_config_domain_is_excepted(&cfg, "allowed.custom.test"));
    assert(!suite_dns_config_domain_is_excepted(&cfg, "sony.com"));
    assert(suite_dns_mandatory_match("sony.com"));

    suite_dns_config_release(&cfg);
}

static void test_network_profile_bounds(void) {
    suite_dns_config cfg = {0};

    static const char wildcard_bind[] =
        "[general]\n"
        "bind=0.0.0.0\n";
    assert(suite_dns_config_parse_text(
        &cfg, wildcard_bind, sizeof(wildcard_bind) - 1) != 0);
    suite_dns_config_release(&cfg);

    static const char lan_bind[] =
        "[general]\n"
        "bind=192.168.1.10\n";
    assert(suite_dns_config_parse_text(
        &cfg, lan_bind, sizeof(lan_bind) - 1) != 0);
    suite_dns_config_release(&cfg);

    static const char loopback_bind[] =
        "[general]\n"
        "bind=127.0.0.2\n"
        "bind6=::1\n";
    assert(suite_dns_config_parse_text(
        &cfg, loopback_bind, sizeof(loopback_bind) - 1) == 0);
    assert(strcmp(cfg.bind_text, "127.0.0.2") == 0);
    assert(cfg.bind6_enabled);
    suite_dns_config_release(&cfg);

    static const char external_bind6[] =
        "[general]\n"
        "bind6=2001:db8::1\n";
    assert(suite_dns_config_parse_text(
        &cfg, external_bind6, sizeof(external_bind6) - 1) != 0);
    suite_dns_config_release(&cfg);

    static const char bad_upstream[] =
        "[upstream]\n"
        "server=999.999.999.999\n";
    assert(suite_dns_config_parse_text(
        &cfg, bad_upstream, sizeof(bad_upstream) - 1) != 0);
    suite_dns_config_release(&cfg);

    static const char timeout_low[] =
        "[upstream]\n"
        "server=1.1.1.1\n"
        "timeout_ms=49\n";
    assert(suite_dns_config_parse_text(
        &cfg, timeout_low, sizeof(timeout_low) - 1) != 0);
    suite_dns_config_release(&cfg);

    static const char timeout_high[] =
        "[upstream]\n"
        "server=1.1.1.1\n"
        "timeout_ms=2001\n";
    assert(suite_dns_config_parse_text(
        &cfg, timeout_high, sizeof(timeout_high) - 1) != 0);
    suite_dns_config_release(&cfg);

    static const char timeout_bounds[] =
        "[upstream]\n"
        "server=1.1.1.1\n"
        "timeout_ms=2000\n";
    assert(suite_dns_config_parse_text(
        &cfg, timeout_bounds, sizeof(timeout_bounds) - 1) == 0);
    assert(cfg.timeout_ms == SUITE_DNS_MAX_TIMEOUT_MS);
    suite_dns_config_release(&cfg);
}

static void test_strict_profile_rejection(void) {
    suite_dns_config cfg = {0};

    static const char unknown_section[] =
        "[mystery]\n"
        "server=1.1.1.1\n";
    assert(suite_dns_config_parse_text(
        &cfg, unknown_section, sizeof(unknown_section) - 1) != 0);
    suite_dns_config_release(&cfg);

    static const char malformed_section[] =
        "[upstream\n"
        "server=1.1.1.1\n";
    assert(suite_dns_config_parse_text(
        &cfg, malformed_section, sizeof(malformed_section) - 1) != 0);
    suite_dns_config_release(&cfg);

    static const char trailing_section_junk[] =
        "[general]junk\n"
        "debug=0\n";
    assert(suite_dns_config_parse_text(
        &cfg, trailing_section_junk, sizeof(trailing_section_junk) - 1) != 0);
    suite_dns_config_release(&cfg);

    static const char unknown_key[] =
        "[general]\n"
        "surprise=1\n";
    assert(suite_dns_config_parse_text(
        &cfg, unknown_key, sizeof(unknown_key) - 1) != 0);
    suite_dns_config_release(&cfg);

    static const char duplicate_bind[] =
        "[general]\n"
        "bind=127.0.0.1\n"
        "bind=127.0.0.2\n";
    assert(suite_dns_config_parse_text(
        &cfg, duplicate_bind, sizeof(duplicate_bind) - 1) != 0);
    suite_dns_config_release(&cfg);

    static const char invalid_debug[] =
        "[general]\n"
        "debug=2\n";
    assert(suite_dns_config_parse_text(
        &cfg, invalid_debug, sizeof(invalid_debug) - 1) != 0);
    suite_dns_config_release(&cfg);

    static const char bad_exception[] =
        "[exceptions]\n"
        "allowed.example=1\n";
    assert(suite_dns_config_parse_text(
        &cfg, bad_exception, sizeof(bad_exception) - 1) != 0);
    suite_dns_config_release(&cfg);

    static const char duplicate_upstream[] =
        "[upstream]\n"
        "server=1.1.1.1\n"
        "server=1.1.1.1\n";
    assert(suite_dns_config_parse_text(
        &cfg, duplicate_upstream, sizeof(duplicate_upstream) - 1) != 0);
    suite_dns_config_release(&cfg);

    static const char duplicate_override[] =
        "[overrides]\n"
        "example.org=1.2.3.4\n"
        "example.org=5.6.7.8\n";
    assert(suite_dns_config_parse_text(
        &cfg, duplicate_override, sizeof(duplicate_override) - 1) != 0);
    suite_dns_config_release(&cfg);

    static const char duplicate_exception[] =
        "[exceptions]\n"
        "allowed.example\n"
        "allowed.example\n";
    assert(suite_dns_config_parse_text(
        &cfg, duplicate_exception, sizeof(duplicate_exception) - 1) != 0);
    suite_dns_config_release(&cfg);

    static const char embedded_nul[] = {
        '[','g','e','n','e','r','a','l',']','\n',
        'b','i','n','d','=','1','2','7','.','0','.','0','.','1','\n',
        '\0',
        '[','u','p','s','t','r','e','a','m',']','\n',
        's','e','r','v','e','r','=','1','.','1','.','1','.','1','\n'
    };
    assert(suite_dns_config_parse_text(
        &cfg, embedded_nul, sizeof(embedded_nul)) != 0);
    suite_dns_config_release(&cfg);
}

static void test_standard_profile_deduplicates_all_mandatory_rules(void) {
    FILE *fp = fopen("policy/nanodns4096.ini", "rb");
    assert(fp);
    assert(fseek(fp, 0, SEEK_END) == 0);
    long size = ftell(fp);
    assert(size > 0);
    assert(fseek(fp, 0, SEEK_SET) == 0);

    char *bytes = malloc((size_t)size + 1);
    assert(bytes);
    assert(fread(bytes, 1, (size_t)size, fp) == (size_t)size);
    fclose(fp);
    bytes[size] = '\0';

    suite_dns_config cfg = {0};
    assert(suite_dns_config_parse_text(&cfg, bytes, (size_t)size) == 0);
    free(bytes);

    assert(cfg.mandatory_duplicates_skipped == 1719u);
    assert(cfg.rule_count == 0);
    assert(cfg.exception_count == 0);
    assert(cfg.upstream_count == 4);
    assert(cfg.timeout_ms == 1500);

    suite_dns_config_release(&cfg);
}

static void test_mandatory_cannot_be_excepted_or_remapped(void) {
    static const char text[] =
        "[overrides]\n"
        "playstation.com=1.2.3.4\n"
        "[exceptions]\n"
        "playstation.com\n";

    suite_dns_config cfg = {0};
    assert(suite_dns_config_parse_text(&cfg, text, sizeof(text) - 1) == 0);

    assert(!suite_dns_config_domain_is_excepted(&cfg, "playstation.com"));
    assert(suite_dns_config_find_override(&cfg, "playstation.com") == NULL);
    assert(suite_dns_mandatory_match("playstation.com"));

    suite_dns_config_release(&cfg);
}

static void test_file_loader_rejects_aliasing(void) {
    static const char profile[] =
        "[upstream]\n"
        "server=1.1.1.1\n"
        "[overrides]\n"
        "example.org=10.20.30.40\n";
    char dir[]="/tmp/nanosuite-dns-config-XXXXXX";
    char path[256],hard[256],sym[256];
    suite_dns_config cfg={0};

    assert(mkdtemp(dir)!=NULL);
    assert(snprintf(path,sizeof(path),"%s/profile.ini",dir)>0);
    assert(snprintf(hard,sizeof(hard),"%s/hard.ini",dir)>0);
    assert(snprintf(sym,sizeof(sym),"%s/sym.ini",dir)>0);

    int fd=open(path,O_WRONLY|O_CREAT|O_EXCL,0600);
    assert(fd>=0);
    assert(write(fd,profile,sizeof(profile)-1)==(ssize_t)(sizeof(profile)-1));
    assert(close(fd)==0);

    assert(suite_dns_config_load_file(&cfg,path)==0);
    assert(cfg.rule_count==1);
    suite_dns_config_release(&cfg);

    assert(link(path,hard)==0);
    assert(suite_dns_config_load_file(&cfg,path)!=0);
    assert(unlink(hard)==0);

    assert(symlink(path,sym)==0);
    assert(suite_dns_config_load_file(&cfg,sym)!=0);
    assert(unlink(sym)==0);

    assert(suite_dns_config_load_file(&cfg,path)==0);
    suite_dns_config_release(&cfg);

    assert(unlink(path)==0);
    assert(rmdir(dir)==0);
}

int main(void) {
    test_defaults();
    test_custom_profile();
    test_network_profile_bounds();
    test_strict_profile_rejection();
    test_standard_profile_deduplicates_all_mandatory_rules();
    test_mandatory_cannot_be_excepted_or_remapped();
    test_file_loader_rejects_aliasing();
    puts("dns config tests: OK");
    return 0;
}
