#define _POSIX_C_SOURCE 200809L
#include "../src/suite_status_ps5.h"
#include "../src/suite_status_wire.h"

#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static suite_status_record verified_record(void) {
    suite_status_record r;
    memset(&r,0,sizeof(r));
    r.boot_sec=123;
    r.boot_usec=456;
    r.writer_pid=42;
    r.global_state=SUITE_STATUS_VERIFIED;
    r.firewall_state=SUITE_STATUS_FIREWALL_STATE_VERIFIED;
    r.firewall_assurance=SUITE_STATUS_FIREWALL_ASSURANCE_NATIVE_SELECTIVE_V1;
    r.dns_state=SUITE_STATUS_DNS_VERIFIED;
    r.monotonic_ms=1000;
    r.sequence=1;
    r.heartbeat_ms=2000;
    r.flags=SUITE_STATUS_FLAG_DNS_ENABLED|
            SUITE_STATUS_FLAG_DNS_WORKER|
            SUITE_STATUS_FLAG_DNS_IPV4;
    r.dns_queries=10;
    r.dns_local_responses=7;
    return r;
}

static void test_wire_roundtrip(void) {
    suite_status_record in=verified_record(),out;
    uint8_t wire[SUITE_STATUS_WIRE_SIZE];

    assert(suite_status_encode(&in,wire)==SUITE_STATUS_OK);
    assert(suite_status_decode(wire,sizeof(wire),&out)==SUITE_STATUS_OK);
    assert(out.global_state==SUITE_STATUS_VERIFIED);
    assert(out.firewall_state==SUITE_STATUS_FIREWALL_STATE_VERIFIED);
    assert(out.firewall_assurance==SUITE_STATUS_FIREWALL_ASSURANCE_NATIVE_SELECTIVE_V1);
    assert(out.dns_state==SUITE_STATUS_DNS_VERIFIED);
    assert(out.dns_queries==10);
    assert(out.dns_local_responses==7);

    wire[20]^=0x40;
    assert(suite_status_decode(wire,sizeof(wire),&out)==SUITE_STATUS_BAD_CHECKSUM);
}

static void test_semantic_guards(void) {
    suite_status_record r=verified_record();
    uint8_t wire[SUITE_STATUS_WIRE_SIZE];

    r.firewall_assurance=0;
    assert(suite_status_encode(&r,wire)==SUITE_STATUS_BAD_COMBINATION);

    r=verified_record();
    r.dns_state=SUITE_STATUS_DNS_DEGRADED;
    assert(suite_status_encode(&r,wire)==SUITE_STATUS_BAD_COMBINATION);

    r=verified_record();
    r.global_state=SUITE_STATUS_DEGRADED_DNS;
    r.dns_state=SUITE_STATUS_DNS_DEGRADED;
    assert(suite_status_encode(&r,wire)==SUITE_STATUS_OK);

    r=verified_record();
    r.dns_state=SUITE_STATUS_DNS_DISABLED;
    r.flags&=~SUITE_STATUS_FLAG_DNS_ENABLED;
    assert(suite_status_encode(&r,wire)==SUITE_STATUS_BAD_COMBINATION);

    r=verified_record();
    r.dns_state=SUITE_STATUS_DNS_DISABLED;
    r.flags=0;
    assert(suite_status_encode(&r,wire)==SUITE_STATUS_OK);

    r=verified_record();
    r.global_state=SUITE_STATUS_DEGRADED_FIREWALL;
    assert(suite_status_encode(&r,wire)==SUITE_STATUS_BAD_COMBINATION);

    r=verified_record();
    r.global_state=SUITE_STATUS_DEGRADED_FIREWALL;
    r.firewall_state=SUITE_STATUS_FIREWALL_STATE_DEGRADED;
    r.firewall_assurance=SUITE_STATUS_FIREWALL_ASSURANCE_NONE;
    assert(suite_status_encode(&r,wire)==SUITE_STATUS_OK);

    r=verified_record();
    r.global_state=SUITE_STATUS_DEGRADED_FIREWALL;
    r.firewall_state=SUITE_STATUS_FIREWALL_STATE_DEGRADED;
    r.firewall_assurance=SUITE_STATUS_FIREWALL_ASSURANCE_NONE;
    r.dns_state=SUITE_STATUS_DNS_COMPROMISED;
    assert(suite_status_encode(&r,wire)==SUITE_STATUS_BAD_COMBINATION);

    r=verified_record();
    r.global_state=SUITE_STATUS_COMPROMISED;
    assert(suite_status_encode(&r,wire)==SUITE_STATUS_OK);

    r=verified_record();
    r.global_state=SUITE_STATUS_COMPROMISED;
    r.dns_state=SUITE_STATUS_DNS_COMPROMISED;
    assert(suite_status_encode(&r,wire)==SUITE_STATUS_OK);

    r=verified_record();
    r.global_state=SUITE_STATUS_COMPROMISED;
    r.firewall_state=SUITE_STATUS_FIREWALL_STATE_DEGRADED;
    r.firewall_assurance=SUITE_STATUS_FIREWALL_ASSURANCE_NONE;
    assert(suite_status_encode(&r,wire)==SUITE_STATUS_OK);

    r=verified_record();
    r.flags|=SUITE_STATUS_FLAG_DNS_CONFIG_FALLBACK;
    assert(suite_status_encode(&r,wire)==SUITE_STATUS_BAD_COMBINATION);

    r=verified_record();
    r.global_state=SUITE_STATUS_DEGRADED_DNS;
    r.dns_state=SUITE_STATUS_DNS_DEGRADED;
    r.flags|=SUITE_STATUS_FLAG_DNS_CONFIG_FALLBACK;
    assert(suite_status_encode(&r,wire)==SUITE_STATUS_OK);
    assert(suite_status_decode(wire,sizeof(wire),&r)==SUITE_STATUS_OK);
    assert(r.flags&SUITE_STATUS_FLAG_DNS_CONFIG_FALLBACK);

    r=verified_record();
    r.flags|=0x80000000u;
    assert(suite_status_encode(&r,wire)==SUITE_STATUS_BAD_COMBINATION);

    r=verified_record();
    r.flags&=~SUITE_STATUS_FLAG_DNS_WORKER;
    assert(suite_status_encode(&r,wire)==SUITE_STATUS_BAD_COMBINATION);

    r=verified_record();
    r.flags&=~SUITE_STATUS_FLAG_DNS_IPV4;
    assert(suite_status_encode(&r,wire)==SUITE_STATUS_BAD_COMBINATION);

    r=verified_record();
    r.dns_state=SUITE_STATUS_DNS_DISABLED;
    r.flags=SUITE_STATUS_FLAG_DNS_WORKER;
    assert(suite_status_encode(&r,wire)==SUITE_STATUS_BAD_COMBINATION);
}

static void test_atomic_file_publication(void) {
    char dir[]="/tmp/nanosuite-status-XXXXXX";
    suite_status_ps5_context ctx;
    suite_status_record in=verified_record(),out;
    uint8_t wire[SUITE_STATUS_WIRE_SIZE];
    char path[256];
    int fd;

    assert(mkdtemp(dir)!=NULL);
    assert(suite_status_ps5_init(&ctx,dir,"status.bin",555,666,1500)==0);

    in.boot_sec=1;
    in.boot_usec=2;
    in.writer_pid=3;
    in.heartbeat_ms=2000;
    in.sequence=77;

    /*
     * Simulate a crash residue from the former PID+sequence temp scheme.
     * The new boot/monotonic-qualified temp name must not collide with it.
     */
    char stale[256];
    assert(snprintf(
        stale,sizeof(stale),"%s/.status.%u.%llu.tmp",
        dir,(unsigned)getpid(),(unsigned long long)in.sequence)>0);
    int stale_fd=open(stale,O_WRONLY|O_CREAT|O_EXCL,0600);
    assert(stale_fd>=0);
    assert(close(stale_fd)==0);

    assert(suite_status_ps5_publish(&ctx,&in)==0);

    assert(snprintf(path,sizeof(path),"%s/status.bin",dir)>0);
    fd=open(path,O_RDONLY);
    assert(fd>=0);
    assert(read(fd,wire,sizeof(wire))==(ssize_t)sizeof(wire));
    close(fd);

    assert(suite_status_decode(wire,sizeof(wire),&out)==SUITE_STATUS_OK);
    assert(out.boot_sec==555);
    assert(out.boot_usec==666);
    assert(out.writer_pid==(uint32_t)getpid());
    assert(out.heartbeat_ms==1500);
    assert(out.sequence==77);

    assert(suite_status_ps5_remove(&ctx)==0);
    assert(access(path,F_OK)!=0);
    /* Removal is intentionally idempotent: ENOENT is already-clear proof. */
    assert(suite_status_ps5_remove(&ctx)==0);
    assert(unlink(stale)==0);
    assert(rmdir(dir)==0);
}

static int fake_pid_alive(void *ctx,uint32_t pid) {
    uint32_t expected=*(uint32_t *)ctx;
    return pid==expected?1:0;
}

static void test_runtime_validation(void) {
    suite_status_record in=verified_record(),out;
    uint8_t wire[SUITE_STATUS_WIRE_SIZE];
    uint32_t expected_pid=in.writer_pid;

    assert(suite_status_encode(&in,wire)==SUITE_STATUS_OK);
    assert(suite_status_validate(
        wire,sizeof(wire),in.boot_sec,in.boot_usec,
        in.monotonic_ms+100,500,0,
        fake_pid_alive,&expected_pid,&out)==SUITE_STATUS_OK);

    assert(suite_status_validate(
        wire,sizeof(wire),in.boot_sec+1,in.boot_usec,
        in.monotonic_ms+100,500,0,
        fake_pid_alive,&expected_pid,NULL)==SUITE_STATUS_WRONG_BOOT);

    assert(suite_status_validate(
        wire,sizeof(wire),in.boot_sec,in.boot_usec,
        in.monotonic_ms-1,500,0,
        fake_pid_alive,&expected_pid,NULL)==SUITE_STATUS_TIME_WENT_BACKWARDS);

    assert(suite_status_validate(
        wire,sizeof(wire),in.boot_sec,in.boot_usec,
        in.monotonic_ms+1000,500,0,
        fake_pid_alive,&expected_pid,NULL)==SUITE_STATUS_STALE);

    assert(suite_status_validate(
        wire,sizeof(wire),in.boot_sec,in.boot_usec,
        in.monotonic_ms+100,500,in.sequence,
        fake_pid_alive,&expected_pid,NULL)==SUITE_STATUS_REPLAYED_SEQUENCE);

    expected_pid++;
    assert(suite_status_validate(
        wire,sizeof(wire),in.boot_sec,in.boot_usec,
        in.monotonic_ms+100,500,0,
        fake_pid_alive,&expected_pid,NULL)==SUITE_STATUS_DEAD_WRITER);
}

int main(void) {
    test_wire_roundtrip();
    test_semantic_guards();
    test_runtime_validation();
    test_atomic_file_publication();
    puts("suite status tests: OK");
    return 0;
}
