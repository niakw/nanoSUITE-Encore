#define _POSIX_C_SOURCE 200809L
#include "../src/suite_dns_supervisor.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int acquire_calls;
static int release_calls;
static suite_scenet_result acquire_result = SUITE_SCENET_OK;
static suite_scenet_result release_result = SUITE_SCENET_OK;

suite_scenet_result suite_scenet_ps5_client_acquire(
    suite_scenet_client client) {
    (void)client;
    assert(!"default SceNet acquire must not be used by supervisor unit test");
    return SUITE_SCENET_BAD_STATE;
}

suite_scenet_result suite_scenet_ps5_client_release(
    suite_scenet_client client) {
    (void)client;
    assert(!"default SceNet release must not be used by supervisor unit test");
    return SUITE_SCENET_BAD_STATE;
}

static suite_scenet_result fake_acquire(suite_scenet_client client) {
    assert(client == SUITE_SCENET_CLIENT_DNS);
    acquire_calls++;
    return acquire_result;
}

static suite_scenet_result fake_release(suite_scenet_client client) {
    assert(client == SUITE_SCENET_CLIENT_DNS);
    release_calls++;
    return release_result;
}

static const suite_dns_lease_ops fake_ops = {
    .acquire = fake_acquire,
    .release = fake_release,
};

static void reset_fakes(void) {
    acquire_calls = 0;
    release_calls = 0;
    acquire_result = SUITE_SCENET_OK;
    release_result = SUITE_SCENET_OK;
}

static void write_profile(const char *path) {
    FILE *fp = fopen(path, "wb");
    assert(fp);
    assert(fputs(
        "[general]\n"
        "bind=127.0.0.1\n"
        "bind6=off\n"
        "[upstream]\n"
        "server=76.76.2.0\n"
        "timeout_ms=100\n",
        fp) >= 0);
    assert(fclose(fp) == 0);
}

static void test_verified_start_and_clean_stop(const char *profile) {
    suite_dns_supervisor supervisor;
    suite_dns_status status;

    reset_fakes();
    suite_dns_supervisor_init(
        &supervisor, profile, 0, 1, &fake_ops);

    assert(suite_dns_supervisor_start(&supervisor) == 0);
    assert(acquire_calls == 1);
    assert(release_calls == 0);
    assert(supervisor.lease_active);
    assert(supervisor.last_result == 0);

    assert(suite_dns_supervisor_status(&supervisor, &status) == 0);
    assert(status.state == SUITE_DNS_VERIFIED);
    assert(status.worker_alive);
    assert(status.ipv4_listener_active);

    assert(suite_dns_supervisor_tick(&supervisor) == 0);
    assert(acquire_calls == 1);

    assert(suite_dns_supervisor_stop(&supervisor) == 0);
    assert(release_calls == 1);
    assert(!supervisor.lease_active);
    assert(supervisor.stop_failure == SUITE_DNS_STOP_NONE);
}

static void test_lease_failure_latches_compromise(const char *profile) {
    suite_dns_supervisor supervisor;

    reset_fakes();
    acquire_result = SUITE_SCENET_BAD_STATE;
    suite_dns_supervisor_init(
        &supervisor, profile, 0, 1, &fake_ops);

    assert(suite_dns_supervisor_start(&supervisor) == -1);
    assert(acquire_calls == 1);
    assert(supervisor.compromised);
    assert(!supervisor.lease_active);
    assert(supervisor.bridge.engine == NULL);
    assert(!supervisor.bridge.started);

    /* A later apparent acquire success must not self-heal owner ambiguity. */
    acquire_result = SUITE_SCENET_OK;
    assert(suite_dns_supervisor_tick(&supervisor) == -1);
    assert(acquire_calls == 1);
    assert(!supervisor.lease_active);
    assert(supervisor.bridge.engine == NULL);

    /* Shutdown remains fail-closed so outer Firewall teardown is retained. */
    assert(suite_dns_supervisor_stop(&supervisor) == -1);
    assert(supervisor.stop_failure == SUITE_DNS_STOP_LEASE_FAILED);
    assert(release_calls == 0);
}

static void test_release_failure_latches_and_preserves_lease(const char *profile) {
    suite_dns_supervisor supervisor;

    reset_fakes();
    suite_dns_supervisor_init(
        &supervisor, profile, 0, 1, &fake_ops);
    assert(suite_dns_supervisor_start(&supervisor) == 0);

    release_result = SUITE_SCENET_BAD_STATE;
    assert(suite_dns_supervisor_stop(&supervisor) == -1);
    assert(supervisor.stop_failure == SUITE_DNS_STOP_LEASE_FAILED);
    assert(supervisor.compromised);
    assert(supervisor.lease_active);
    assert(release_calls == 1);
    assert(supervisor.bridge.engine == NULL);

    /*
     * Even if a later fake backend says OK, an ambiguous release is not
     * retried in-process. The lease marker is deliberately retained.
     */
    release_result = SUITE_SCENET_OK;
    assert(suite_dns_supervisor_stop(&supervisor) == -1);
    assert(supervisor.stop_failure == SUITE_DNS_STOP_LEASE_FAILED);
    assert(supervisor.lease_active);
    assert(release_calls == 1);
}

static void test_disabled_never_acquires(const char *profile) {
    suite_dns_supervisor supervisor;

    reset_fakes();
    suite_dns_supervisor_init(
        &supervisor, profile, 0, 0, &fake_ops);
    assert(suite_dns_supervisor_start(&supervisor) == 0);
    assert(suite_dns_supervisor_tick(&supervisor) == 0);
    assert(suite_dns_supervisor_stop(&supervisor) == 0);
    assert(acquire_calls == 0);
    assert(release_calls == 0);
}

static void test_bridge_compromise_is_not_owner_compromise(const char *profile) {
    suite_dns_supervisor supervisor;

    reset_fakes();
    suite_dns_supervisor_init(
        &supervisor, profile, 0, 1, &fake_ops);

    /* Simulate a DNS-component-local terminal fault before engine startup. */
    supervisor.bridge.compromised = 1;
    assert(suite_dns_supervisor_start(&supervisor) == -1);
    assert(acquire_calls == 1);
    assert(supervisor.lease_active);
    assert(!supervisor.compromised);

    /*
     * Because shared ownership itself is still proven, shutdown may release
     * the DNS lease normally after the bridge reports a clean no-engine stop.
     */
    assert(suite_dns_supervisor_stop(&supervisor) == 0);
    assert(release_calls == 1);
    assert(!supervisor.lease_active);
    assert(!supervisor.compromised);
    assert(supervisor.stop_failure == SUITE_DNS_STOP_NONE);
}

int main(void) {
    const char *profile = "/tmp/nanosuite-supervisor-profile.ini";

    (void)unlink(profile);
    write_profile(profile);

    test_verified_start_and_clean_stop(profile);
    test_lease_failure_latches_compromise(profile);
    test_release_failure_latches_and_preserves_lease(profile);
    test_disabled_never_acquires(profile);
    test_bridge_compromise_is_not_owner_compromise(profile);

    assert(unlink(profile) == 0);
    puts("dns supervisor tests: OK");
    return 0;
}
