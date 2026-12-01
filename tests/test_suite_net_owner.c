#include "../src/suite_net_owner.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    int init_calls;
    int term_calls;
    int init_rc;
    int term_rc;
} fake_net;

static int fake_init(void *ctx) {
    fake_net *f = ctx;
    f->init_calls++;
    return f->init_rc;
}

static int fake_term(void *ctx) {
    fake_net *f = ctx;
    f->term_calls++;
    return f->term_rc;
}

static void test_single_init_multiple_clients(void) {
    fake_net f = {0};
    suite_net_owner o;
    suite_net_owner_init(&o, fake_init, fake_term, &f);

    assert(suite_net_acquire(&o) == SUITE_NET_OK);
    assert(suite_net_acquire(&o) == SUITE_NET_ALREADY_ACTIVE);
    assert(f.init_calls == 1);
    assert(o.leases == 2);
    assert(o.initialized);

    assert(suite_net_release(&o) == SUITE_NET_DEFERRED);
    assert(f.term_calls == 0);
    assert(o.leases == 1);

    assert(suite_net_release(&o) == SUITE_NET_OK);
    assert(f.term_calls == 1);
    assert(!o.initialized);
}

static void test_recovery_obligation_blocks_term(void) {
    fake_net f = {0};
    suite_net_owner o;
    suite_net_owner_init(&o, fake_init, fake_term, &f);

    assert(suite_net_acquire(&o) == SUITE_NET_OK);
    assert(suite_net_hold_recovery(&o) == SUITE_NET_OK);
    assert(suite_net_release(&o) == SUITE_NET_DEFERRED);
    assert(o.leases == 0);
    assert(o.recovery_obligations == 1);
    assert(o.initialized);
    assert(f.term_calls == 0);

    assert(suite_net_finalize(&o) == SUITE_NET_DEFERRED);
    assert(f.term_calls == 0);

    assert(suite_net_release_recovery(&o) == SUITE_NET_OK);
    assert(f.term_calls == 1);
    assert(!o.initialized);
}

static void test_multiple_recovery_obligations(void) {
    fake_net f = {0};
    suite_net_owner o;
    suite_net_owner_init(&o, fake_init, fake_term, &f);

    assert(suite_net_acquire(&o) == SUITE_NET_OK);
    assert(suite_net_hold_recovery(&o) == SUITE_NET_OK);
    assert(suite_net_hold_recovery(&o) == SUITE_NET_OK);
    assert(suite_net_release(&o) == SUITE_NET_DEFERRED);
    assert(suite_net_release_recovery(&o) == SUITE_NET_DEFERRED);
    assert(f.term_calls == 0);
    assert(suite_net_release_recovery(&o) == SUITE_NET_OK);
    assert(f.term_calls == 1);
}

static void test_init_failure_does_not_claim_initialized(void) {
    fake_net f = {.init_rc = -1};
    suite_net_owner o;
    suite_net_owner_init(&o, fake_init, fake_term, &f);

    assert(suite_net_acquire(&o) == SUITE_NET_INIT_FAILED);
    assert(f.init_calls == 1);
    assert(f.term_calls == 0);
    assert(!o.initialized);
    assert(o.leases == 0);
}

static void test_term_failure_retains_context(void) {
    fake_net f = {.term_rc = -1};
    suite_net_owner o;
    suite_net_owner_init(&o, fake_init, fake_term, &f);

    assert(suite_net_acquire(&o) == SUITE_NET_OK);
    assert(suite_net_release(&o) == SUITE_NET_TERM_FAILED);
    assert(f.term_calls == 1);
    assert(o.initialized);
    assert(o.term_failed);
    assert(o.leases == 0);

    /* Fail closed: no implicit re-init or second term after an ambiguous term. */
    assert(suite_net_acquire(&o) == SUITE_NET_BAD_STATE);
    assert(suite_net_finalize(&o) == SUITE_NET_TERM_FAILED);
    assert(f.init_calls == 1);
    assert(f.term_calls == 1);
}

static void test_bad_state_guards(void) {
    fake_net f = {0};
    suite_net_owner o;
    suite_net_owner_init(&o, fake_init, fake_term, &f);

    assert(suite_net_release(&o) == SUITE_NET_BAD_STATE);
    assert(suite_net_hold_recovery(&o) == SUITE_NET_BAD_STATE);
    assert(suite_net_release_recovery(&o) == SUITE_NET_BAD_STATE);

    assert(suite_net_acquire(&o) == SUITE_NET_OK);
    assert(suite_net_release_recovery(&o) == SUITE_NET_BAD_STATE);
    assert(suite_net_release(&o) == SUITE_NET_OK);
}

int main(void) {
    test_single_init_multiple_clients();
    test_recovery_obligation_blocks_term();
    test_multiple_recovery_obligations();
    test_init_failure_does_not_claim_initialized();
    test_term_failure_retains_context();
    test_bad_state_guards();
    puts("suite net owner tests: OK");
    return 0;
}
