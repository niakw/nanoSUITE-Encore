#include "../src/suite_lifecycle.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

enum {
    EV_NET_PREPARE = 1,
    EV_NET_START,
    EV_NET_VERIFY,
    EV_FW_PREPARE,
    EV_FW_START,
    EV_FW_VERIFY,
    EV_DNS_PREPARE,
    EV_DNS_START,
    EV_DNS_VERIFY,
    EV_DNS_STOP,
    EV_FW_STOP,
    EV_NET_STOP
};

typedef struct {
    int events[64];
    size_t count;
    suite_component_result prepare_result;
    suite_component_result start_result;
    suite_component_result verify_result;
    suite_component_result tick_result;
    suite_component_result stop_result;
    int prepare_event;
    int start_event;
    int verify_event;
    int stop_event;
} fake_component;

static void record(fake_component *c, int event) {
    if (event) c->events[c->count++] = event;
}

static suite_component_result fake_prepare(void *ctx) {
    fake_component *c = ctx;
    record(c, c->prepare_event);
    return c->prepare_result;
}

static suite_component_result fake_start(void *ctx) {
    fake_component *c = ctx;
    record(c, c->start_event);
    return c->start_result;
}

static suite_component_result fake_verify(void *ctx) {
    fake_component *c = ctx;
    record(c, c->verify_event);
    return c->verify_result;
}

static suite_component_result fake_tick(void *ctx) {
    fake_component *c = ctx;
    return c->tick_result;
}

static suite_component_result fake_stop(void *ctx) {
    fake_component *c = ctx;
    record(c, c->stop_event);
    return c->stop_result;
}

static fake_component component(int p, int s, int v, int stop) {
    fake_component c;
    memset(&c, 0, sizeof(c));
    c.prepare_result = SUITE_COMPONENT_OK;
    c.start_result = SUITE_COMPONENT_OK;
    c.verify_result = SUITE_COMPONENT_OK;
    c.tick_result = SUITE_COMPONENT_OK;
    c.stop_result = SUITE_COMPONENT_OK;
    c.prepare_event = p;
    c.start_event = s;
    c.verify_event = v;
    c.stop_event = stop;
    return c;
}

static suite_component_ops ops(fake_component *c) {
    suite_component_ops o = {
        .prepare = fake_prepare,
        .start = fake_start,
        .verify = fake_verify,
        .tick = fake_tick,
        .stop = fake_stop,
        .ctx = c,
    };
    return o;
}

static void append_events(int *out, size_t *n, const fake_component *c) {
    for (size_t i = 0; i < c->count; ++i) out[(*n)++] = c->events[i];
}

static void test_full_start_and_stop(void) {
    fake_component net = component(EV_NET_PREPARE, EV_NET_START, EV_NET_VERIFY, EV_NET_STOP);
    fake_component fw = component(EV_FW_PREPARE, EV_FW_START, EV_FW_VERIFY, EV_FW_STOP);
    fake_component dns = component(EV_DNS_PREPARE, EV_DNS_START, EV_DNS_VERIFY, EV_DNS_STOP);
    suite_component_ops n = ops(&net), f = ops(&fw), d = ops(&dns);
    suite_runtime rt;

    suite_runtime_init(&rt, &n, &f, &d, 1);
    assert(suite_runtime_start(&rt) == SUITE_RESULT_OK);
    assert(rt.state == SUITE_STATE_VERIFIED);
    assert(rt.network_active && rt.firewall_active && rt.dns_active);

    assert(net.events[0] == EV_NET_PREPARE);
    assert(net.events[1] == EV_NET_START);
    assert(net.events[2] == EV_NET_VERIFY);
    assert(fw.events[0] == EV_FW_PREPARE);
    assert(fw.events[1] == EV_FW_START);
    assert(fw.events[2] == EV_FW_VERIFY);
    assert(dns.events[0] == EV_DNS_PREPARE);
    assert(dns.events[1] == EV_DNS_START);
    assert(dns.events[2] == EV_DNS_VERIFY);

    assert(suite_runtime_stop(&rt) == SUITE_RESULT_STOPPED);
    assert(rt.state == SUITE_STATE_STOPPED);
    assert(!rt.network_active && !rt.firewall_active && !rt.dns_active);

    /* Each component has one final stop event; order is checked by explicit
     * stop counters below because component-local arrays do not share time. */
    assert(dns.events[dns.count - 1] == EV_DNS_STOP);
    assert(fw.events[fw.count - 1] == EV_FW_STOP);
    assert(net.events[net.count - 1] == EV_NET_STOP);
}

typedef struct {
    int events[64];
    size_t count;
} global_trace;

typedef struct {
    global_trace *trace;
    int event;
    suite_component_result result;
} trace_call;

static suite_component_result traced(void *ctx) {
    trace_call *c = ctx;
    c->trace->events[c->trace->count++] = c->event;
    return c->result;
}

static suite_component_ops trace_ops(
    trace_call *prepare,
    trace_call *start,
    trace_call *verify,
    trace_call *tick,
    trace_call *stop) {
    suite_component_ops o = {
        .prepare = prepare ? traced : NULL,
        .start = start ? traced : NULL,
        .verify = verify ? traced : NULL,
        .tick = tick ? traced : NULL,
        .stop = stop ? traced : NULL,
        .ctx = NULL,
    };
    /*
     * A suite_component_ops has one shared ctx, so the global ordering test
     * uses one small dispatcher object per component below instead.
     */
    (void)o;
    return (suite_component_ops){0};
}

typedef struct {
    global_trace *trace;
    int prep, start, verify, tick, stop;
    suite_component_result prep_r, start_r, verify_r, tick_r, stop_r;
} traced_component;

static suite_component_result tc_prepare(void *ctx) {
    traced_component *c = ctx;
    c->trace->events[c->trace->count++] = c->prep;
    return c->prep_r;
}
static suite_component_result tc_start(void *ctx) {
    traced_component *c = ctx;
    c->trace->events[c->trace->count++] = c->start;
    return c->start_r;
}
static suite_component_result tc_verify(void *ctx) {
    traced_component *c = ctx;
    c->trace->events[c->trace->count++] = c->verify;
    return c->verify_r;
}
static suite_component_result tc_tick(void *ctx) {
    traced_component *c = ctx;
    if (c->tick) c->trace->events[c->trace->count++] = c->tick;
    return c->tick_r;
}
static suite_component_result tc_stop(void *ctx) {
    traced_component *c = ctx;
    c->trace->events[c->trace->count++] = c->stop;
    return c->stop_r;
}
static suite_component_ops tc_ops(traced_component *c) {
    return (suite_component_ops){
        .prepare = tc_prepare,
        .start = tc_start,
        .verify = tc_verify,
        .tick = tc_tick,
        .stop = tc_stop,
        .ctx = c,
    };
}

static traced_component tc(global_trace *t, int p, int s, int v, int stop) {
    return (traced_component){
        .trace=t,.prep=p,.start=s,.verify=v,.stop=stop,
        .prep_r=SUITE_COMPONENT_OK,.start_r=SUITE_COMPONENT_OK,
        .verify_r=SUITE_COMPONENT_OK,.tick_r=SUITE_COMPONENT_OK,
        .stop_r=SUITE_COMPONENT_OK
    };
}

static void test_shutdown_order(void) {
    global_trace trace = {0};
    traced_component net = tc(&trace, EV_NET_PREPARE, EV_NET_START, EV_NET_VERIFY, EV_NET_STOP);
    traced_component fw = tc(&trace, EV_FW_PREPARE, EV_FW_START, EV_FW_VERIFY, EV_FW_STOP);
    traced_component dns = tc(&trace, EV_DNS_PREPARE, EV_DNS_START, EV_DNS_VERIFY, EV_DNS_STOP);
    suite_component_ops n=tc_ops(&net), f=tc_ops(&fw), d=tc_ops(&dns);
    suite_runtime rt;

    suite_runtime_init(&rt,&n,&f,&d,1);
    assert(suite_runtime_start(&rt)==SUITE_RESULT_OK);
    size_t before_stop=trace.count;
    assert(suite_runtime_stop(&rt)==SUITE_RESULT_STOPPED);
    assert(trace.count==before_stop+3);
    assert(trace.events[before_stop+0]==EV_DNS_STOP);
    assert(trace.events[before_stop+1]==EV_FW_STOP);
    assert(trace.events[before_stop+2]==EV_NET_STOP);
}

static void test_dns_failure_keeps_firewall(void) {
    global_trace trace = {0};
    traced_component net = tc(&trace, EV_NET_PREPARE, EV_NET_START, EV_NET_VERIFY, EV_NET_STOP);
    traced_component fw = tc(&trace, EV_FW_PREPARE, EV_FW_START, EV_FW_VERIFY, EV_FW_STOP);
    traced_component dns = tc(&trace, EV_DNS_PREPARE, EV_DNS_START, EV_DNS_VERIFY, EV_DNS_STOP);
    dns.start_r = SUITE_COMPONENT_RETRYABLE;
    suite_component_ops n=tc_ops(&net), f=tc_ops(&fw), d=tc_ops(&dns);
    suite_runtime rt;

    suite_runtime_init(&rt,&n,&f,&d,1);
    assert(suite_runtime_start(&rt)==SUITE_RESULT_DEGRADED_DNS);
    assert(rt.state==SUITE_STATE_DEGRADED_DNS);
    assert(rt.network_active);
    assert(rt.firewall_active);
    assert(!rt.dns_active);

    size_t before_stop=trace.count;
    assert(suite_runtime_stop(&rt)==SUITE_RESULT_STOPPED);
    assert(trace.count==before_stop+2);
    assert(trace.events[before_stop+0]==EV_FW_STOP);
    assert(trace.events[before_stop+1]==EV_NET_STOP);
}

static void test_dns_retry_recovers(void) {
    global_trace trace = {0};
    traced_component net = tc(&trace, EV_NET_PREPARE, EV_NET_START, EV_NET_VERIFY, EV_NET_STOP);
    traced_component fw = tc(&trace, EV_FW_PREPARE, EV_FW_START, EV_FW_VERIFY, EV_FW_STOP);
    traced_component dns = tc(&trace, EV_DNS_PREPARE, EV_DNS_START, EV_DNS_VERIFY, EV_DNS_STOP);
    dns.start_r = SUITE_COMPONENT_RETRYABLE;
    suite_component_ops n=tc_ops(&net), f=tc_ops(&fw), d=tc_ops(&dns);
    suite_runtime rt;

    suite_runtime_init(&rt,&n,&f,&d,1);
    assert(suite_runtime_start(&rt)==SUITE_RESULT_DEGRADED_DNS);
    dns.start_r = SUITE_COMPONENT_OK;
    assert(suite_runtime_retry_dns(&rt)==SUITE_RESULT_OK);
    assert(rt.state==SUITE_STATE_VERIFIED);
    assert(rt.dns_active);
    assert(suite_runtime_stop(&rt)==SUITE_RESULT_STOPPED);
}

static void test_clean_firewall_failure_never_starts_dns(void) {
    global_trace trace = {0};
    traced_component net = tc(&trace, EV_NET_PREPARE, EV_NET_START, EV_NET_VERIFY, EV_NET_STOP);
    traced_component fw = tc(&trace, EV_FW_PREPARE, EV_FW_START, EV_FW_VERIFY, EV_FW_STOP);
    traced_component dns = tc(&trace, EV_DNS_PREPARE, EV_DNS_START, EV_DNS_VERIFY, EV_DNS_STOP);
    fw.start_r = SUITE_COMPONENT_FAILED_CLEAN;
    suite_component_ops n=tc_ops(&net), f=tc_ops(&fw), d=tc_ops(&dns);
    suite_runtime rt;

    suite_runtime_init(&rt,&n,&f,&d,1);
    assert(suite_runtime_start(&rt)==SUITE_RESULT_FIREWALL_FAILED);
    assert(rt.state==SUITE_STATE_STOPPED);
    assert(!rt.firewall_active && !rt.dns_active);
    assert(!rt.network_active);
    for(size_t i=0;i<trace.count;++i)
        assert(trace.events[i]!=EV_DNS_START);
}

static void test_compromised_firewall_preserves_network_context(void) {
    global_trace trace = {0};
    traced_component net = tc(&trace, EV_NET_PREPARE, EV_NET_START, EV_NET_VERIFY, EV_NET_STOP);
    traced_component fw = tc(&trace, EV_FW_PREPARE, EV_FW_START, EV_FW_VERIFY, EV_FW_STOP);
    traced_component dns = tc(&trace, EV_DNS_PREPARE, EV_DNS_START, EV_DNS_VERIFY, EV_DNS_STOP);
    fw.start_r = SUITE_COMPONENT_COMPROMISED;
    suite_component_ops n=tc_ops(&net), f=tc_ops(&fw), d=tc_ops(&dns);
    suite_runtime rt;

    suite_runtime_init(&rt,&n,&f,&d,1);
    assert(suite_runtime_start(&rt)==SUITE_RESULT_COMPROMISED);
    assert(rt.state==SUITE_STATE_COMPROMISED_FIREWALL);
    assert(rt.network_active);
    assert(!rt.dns_active);
    for(size_t i=0;i<trace.count;++i)
        assert(trace.events[i]!=EV_NET_STOP);
}

int main(void) {
    test_full_start_and_stop();
    test_shutdown_order();
    test_dns_failure_keeps_firewall();
    test_dns_retry_recovers();
    test_clean_firewall_failure_never_starts_dns();
    test_compromised_firewall_preserves_network_context();
    puts("suite lifecycle tests: OK");
    return 0;
}
