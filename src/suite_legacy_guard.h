#ifndef NANOSUITE_LEGACY_GUARD_H
#define NANOSUITE_LEGACY_GUARD_H

#ifdef __cplusplus
extern "C" {
#endif

#define SUITE_LEGACY_FIREWALL_LOCK "/data/nanofirewall/nanofirewall.lock"
#define SUITE_LEGACY_DNS_LOCK "/data/nanodns/resident.lock"

typedef enum {
    SUITE_LEGACY_CLEAR = 0,
    SUITE_LEGACY_ACTIVE = 1,
    SUITE_LEGACY_UNPROVEN = -1
} suite_legacy_guard_result;

/*
 * Read-only admission probe for a kernel record-lock file.
 *
 * Missing file => CLEAR.
 * Existing unlocked regular single-link file => CLEAR (stale file is safe).
 * Conflicting record lock => ACTIVE.
 * Any metadata/open/fcntl ambiguity => UNPROVEN.
 *
 * This function never creates, locks, unlocks, truncates or deletes the file.
 */
suite_legacy_guard_result suite_legacy_lock_probe(const char *path);

/*
 * Probe the two standalone parent resident locks. ACTIVE dominates UNPROVEN;
 * otherwise any UNPROVEN result fails closed. path_out identifies the path
 * that caused the non-CLEAR result and points to a static constant.
 */
suite_legacy_guard_result suite_legacy_residents_probe(
    const char **path_out);

const char *suite_legacy_guard_result_name(
    suite_legacy_guard_result result);

#ifdef __cplusplus
}
#endif

#endif
