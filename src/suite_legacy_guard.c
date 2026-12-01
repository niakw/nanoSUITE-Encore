#define _POSIX_C_SOURCE 200809L
#include "suite_legacy_guard.h"

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif

suite_legacy_guard_result suite_legacy_lock_probe(const char *path) {
    int fd;
    struct stat st;
    struct flock probe;

    if (!path || !*path) return SUITE_LEGACY_UNPROVEN;

    fd = open(path, O_RDWR | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return errno == ENOENT ? SUITE_LEGACY_CLEAR : SUITE_LEGACY_UNPROVEN;

    if (fstat(fd, &st) != 0 ||
        !S_ISREG(st.st_mode) ||
        st.st_nlink != 1) {
        (void)close(fd);
        return SUITE_LEGACY_UNPROVEN;
    }

    memset(&probe, 0, sizeof(probe));
    probe.l_type = F_WRLCK;
    probe.l_whence = SEEK_SET;

    if (fcntl(fd, F_GETLK, &probe) != 0) {
        (void)close(fd);
        return SUITE_LEGACY_UNPROVEN;
    }

    suite_legacy_guard_result result =
        probe.l_type == F_UNLCK ? SUITE_LEGACY_CLEAR : SUITE_LEGACY_ACTIVE;

    if (close(fd) != 0)
        return SUITE_LEGACY_UNPROVEN;
    return result;
}

suite_legacy_guard_result suite_legacy_residents_probe(
    const char **path_out) {
    suite_legacy_guard_result firewall;
    suite_legacy_guard_result dns;

    if (path_out) *path_out = NULL;

    firewall = suite_legacy_lock_probe(SUITE_LEGACY_FIREWALL_LOCK);
    dns = suite_legacy_lock_probe(SUITE_LEGACY_DNS_LOCK);

    if (firewall == SUITE_LEGACY_ACTIVE) {
        if (path_out) *path_out = SUITE_LEGACY_FIREWALL_LOCK;
        return SUITE_LEGACY_ACTIVE;
    }
    if (dns == SUITE_LEGACY_ACTIVE) {
        if (path_out) *path_out = SUITE_LEGACY_DNS_LOCK;
        return SUITE_LEGACY_ACTIVE;
    }

    if (firewall == SUITE_LEGACY_UNPROVEN) {
        if (path_out) *path_out = SUITE_LEGACY_FIREWALL_LOCK;
        return SUITE_LEGACY_UNPROVEN;
    }
    if (dns == SUITE_LEGACY_UNPROVEN) {
        if (path_out) *path_out = SUITE_LEGACY_DNS_LOCK;
        return SUITE_LEGACY_UNPROVEN;
    }

    return SUITE_LEGACY_CLEAR;
}

const char *suite_legacy_guard_result_name(
    suite_legacy_guard_result result) {
    switch (result) {
    case SUITE_LEGACY_CLEAR: return "CLEAR";
    case SUITE_LEGACY_ACTIVE: return "ACTIVE";
    case SUITE_LEGACY_UNPROVEN: return "UNPROVEN";
    default: return "UNKNOWN";
    }
}
