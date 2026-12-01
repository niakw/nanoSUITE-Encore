#include "suite_status_wire.h"

#include <string.h>

enum {
    O_MAGIC = 0,
    O_VERSION = 4,
    O_SIZE = 6,
    O_BOOT_SEC = 8,
    O_BOOT_USEC = 16,
    O_PID = 24,
    O_GLOBAL = 28,
    O_FIREWALL_STATE = 29,
    O_FIREWALL_ASSURANCE = 30,
    O_DNS_STATE = 31,
    O_MONO_MS = 32,
    O_SEQUENCE = 40,
    O_HEARTBEAT = 48,
    O_FLAGS = 52,
    O_DNS_QUERIES = 56,
    O_DNS_LOCAL = 64,
    O_RESERVED = 72,
    O_CHECKSUM = 76
};

static const uint8_t MAGIC[4] = {'N','S','U','1'};

static void put16(uint8_t *p, uint16_t v) {
    p[0]=(uint8_t)v; p[1]=(uint8_t)(v>>8);
}
static void put32(uint8_t *p, uint32_t v) {
    for(unsigned i=0;i<4;++i)p[i]=(uint8_t)(v>>(i*8));
}
static void put64(uint8_t *p, uint64_t v) {
    for(unsigned i=0;i<8;++i)p[i]=(uint8_t)(v>>(i*8));
}
static uint16_t get16(const uint8_t *p) {
    return (uint16_t)p[0]|((uint16_t)p[1]<<8);
}
static uint32_t get32(const uint8_t *p) {
    uint32_t v=0;for(unsigned i=0;i<4;++i)v|=(uint32_t)p[i]<<(i*8);return v;
}
static uint64_t get64(const uint8_t *p) {
    uint64_t v=0;for(unsigned i=0;i<8;++i)v|=(uint64_t)p[i]<<(i*8);return v;
}

static uint32_t crc32_bytes(const uint8_t *data,size_t length) {
    uint32_t crc=0xffffffffu;
    for(size_t i=0;i<length;++i){
        crc^=data[i];
        for(unsigned b=0;b<8;++b)
            crc=(crc>>1)^((0u-(crc&1u))&0xedb88320u);
    }
    return ~crc;
}

static int global_valid(suite_status_global_state state) {
    return state>=SUITE_STATUS_STARTING&&state<=SUITE_STATUS_COMPROMISED;
}
static int dns_valid(suite_status_dns_state state) {
    return state>=SUITE_STATUS_DNS_DISABLED&&state<=SUITE_STATUS_DNS_COMPROMISED;
}
static int firewall_state_valid(uint8_t state) {
    return state<=SUITE_STATUS_FIREWALL_STATE_DEGRADED;
}
static int assurance_valid(uint8_t assurance) {
    return assurance<=SUITE_STATUS_FIREWALL_ASSURANCE_NATIVE_SELECTIVE_V1;
}

static suite_status_result semantic_validate(const suite_status_record *r) {
    if(!r)return SUITE_STATUS_BAD_SIZE;
    if(r->boot_sec==0||r->boot_usec>=1000000u)
        return SUITE_STATUS_BAD_BOOT_TIME;
    if(r->writer_pid==0)return SUITE_STATUS_BAD_PID;
    if(!global_valid(r->global_state))return SUITE_STATUS_BAD_GLOBAL_STATE;
    if(!firewall_state_valid(r->firewall_state))
        return SUITE_STATUS_BAD_FIREWALL_STATE;
    if(!assurance_valid(r->firewall_assurance))
        return SUITE_STATUS_BAD_FIREWALL_ASSURANCE;
    if(!dns_valid(r->dns_state))return SUITE_STATUS_BAD_DNS_STATE;
    if(r->heartbeat_ms<50u||r->heartbeat_ms>5000u)
        return SUITE_STATUS_BAD_HEARTBEAT;
    if(r->sequence==0)return SUITE_STATUS_BAD_SEQUENCE;

    if(r->global_state==SUITE_STATUS_VERIFIED){
        if(r->firewall_state!=SUITE_STATUS_FIREWALL_STATE_VERIFIED||
           r->firewall_assurance==SUITE_STATUS_FIREWALL_ASSURANCE_NONE)
            return SUITE_STATUS_BAD_COMBINATION;
        if(r->dns_state!=SUITE_STATUS_DNS_DISABLED&&
           r->dns_state!=SUITE_STATUS_DNS_VERIFIED)
            return SUITE_STATUS_BAD_COMBINATION;
    }
    if(r->global_state==SUITE_STATUS_DEGRADED_DNS){
        if(r->firewall_state!=SUITE_STATUS_FIREWALL_STATE_VERIFIED||
           r->firewall_assurance==SUITE_STATUS_FIREWALL_ASSURANCE_NONE||
           r->dns_state!=SUITE_STATUS_DNS_DEGRADED)
            return SUITE_STATUS_BAD_COMBINATION;
    }
    if(r->global_state==SUITE_STATUS_DEGRADED_FIREWALL){
        if((r->firewall_state==SUITE_STATUS_FIREWALL_STATE_VERIFIED&&
            r->firewall_assurance!=SUITE_STATUS_FIREWALL_ASSURANCE_NONE)||
           r->dns_state==SUITE_STATUS_DNS_COMPROMISED)
            return SUITE_STATUS_BAD_COMBINATION;
    }
    if(r->flags&~SUITE_STATUS_FLAG_KNOWN_MASK)
        return SUITE_STATUS_BAD_COMBINATION;

    {
        const uint32_t runtime_flags =
            SUITE_STATUS_FLAG_DNS_WORKER |
            SUITE_STATUS_FLAG_DNS_IPV4 |
            SUITE_STATUS_FLAG_DNS_IPV6 |
            SUITE_STATUS_FLAG_DNS_CONFIG_FALLBACK;

        if(r->dns_state==SUITE_STATUS_DNS_DISABLED){
            if(r->flags&(SUITE_STATUS_FLAG_DNS_ENABLED|runtime_flags))
                return SUITE_STATUS_BAD_COMBINATION;
        }else if(!(r->flags&SUITE_STATUS_FLAG_DNS_ENABLED)){
            return SUITE_STATUS_BAD_COMBINATION;
        }

        if((r->flags&runtime_flags)&&
           !(r->flags&SUITE_STATUS_FLAG_DNS_ENABLED))
            return SUITE_STATUS_BAD_COMBINATION;
    }

    if(r->dns_state==SUITE_STATUS_DNS_VERIFIED){
        if((r->flags&(SUITE_STATUS_FLAG_DNS_WORKER|
                      SUITE_STATUS_FLAG_DNS_IPV4)) !=
           (SUITE_STATUS_FLAG_DNS_WORKER|SUITE_STATUS_FLAG_DNS_IPV4))
            return SUITE_STATUS_BAD_COMBINATION;
        if(r->flags&SUITE_STATUS_FLAG_DNS_CONFIG_FALLBACK)
            return SUITE_STATUS_BAD_COMBINATION;
    }

    if((r->flags&SUITE_STATUS_FLAG_DNS_CONFIG_FALLBACK)&&
       r->dns_state!=SUITE_STATUS_DNS_DEGRADED)
        return SUITE_STATUS_BAD_COMBINATION;

    return SUITE_STATUS_OK;
}

suite_status_result suite_status_encode(
    const suite_status_record *record,
    uint8_t out[SUITE_STATUS_WIRE_SIZE]) {
    suite_status_result valid=semantic_validate(record);
    if(valid!=SUITE_STATUS_OK)return valid;
    if(!out)return SUITE_STATUS_BAD_SIZE;

    memset(out,0,SUITE_STATUS_WIRE_SIZE);
    memcpy(out+O_MAGIC,MAGIC,sizeof(MAGIC));
    put16(out+O_VERSION,SUITE_STATUS_SCHEMA_VERSION);
    put16(out+O_SIZE,SUITE_STATUS_WIRE_SIZE);
    put64(out+O_BOOT_SEC,record->boot_sec);
    put64(out+O_BOOT_USEC,record->boot_usec);
    put32(out+O_PID,record->writer_pid);
    out[O_GLOBAL]=(uint8_t)record->global_state;
    out[O_FIREWALL_STATE]=record->firewall_state;
    out[O_FIREWALL_ASSURANCE]=record->firewall_assurance;
    out[O_DNS_STATE]=(uint8_t)record->dns_state;
    put64(out+O_MONO_MS,record->monotonic_ms);
    put64(out+O_SEQUENCE,record->sequence);
    put32(out+O_HEARTBEAT,record->heartbeat_ms);
    put32(out+O_FLAGS,record->flags);
    put64(out+O_DNS_QUERIES,record->dns_queries);
    put64(out+O_DNS_LOCAL,record->dns_local_responses);
    put32(out+O_CHECKSUM,crc32_bytes(out,O_CHECKSUM));
    return SUITE_STATUS_OK;
}

suite_status_result suite_status_decode(
    const uint8_t *wire,
    size_t length,
    suite_status_record *record) {
    suite_status_record candidate;
    suite_status_result valid;

    if(!wire||!record||length!=SUITE_STATUS_WIRE_SIZE)
        return SUITE_STATUS_BAD_SIZE;
    if(memcmp(wire+O_MAGIC,MAGIC,sizeof(MAGIC))!=0)
        return SUITE_STATUS_BAD_MAGIC;
    if(get16(wire+O_VERSION)!=SUITE_STATUS_SCHEMA_VERSION||
       get16(wire+O_SIZE)!=SUITE_STATUS_WIRE_SIZE)
        return SUITE_STATUS_BAD_VERSION;
    if(get32(wire+O_CHECKSUM)!=crc32_bytes(wire,O_CHECKSUM))
        return SUITE_STATUS_BAD_CHECKSUM;
    if(get32(wire+O_RESERVED)!=0)
        return SUITE_STATUS_BAD_RESERVED;

    memset(&candidate,0,sizeof(candidate));
    candidate.boot_sec=get64(wire+O_BOOT_SEC);
    candidate.boot_usec=get64(wire+O_BOOT_USEC);
    candidate.writer_pid=get32(wire+O_PID);
    candidate.global_state=(suite_status_global_state)wire[O_GLOBAL];
    candidate.firewall_state=wire[O_FIREWALL_STATE];
    candidate.firewall_assurance=wire[O_FIREWALL_ASSURANCE];
    candidate.dns_state=(suite_status_dns_state)wire[O_DNS_STATE];
    candidate.monotonic_ms=get64(wire+O_MONO_MS);
    candidate.sequence=get64(wire+O_SEQUENCE);
    candidate.heartbeat_ms=get32(wire+O_HEARTBEAT);
    candidate.flags=get32(wire+O_FLAGS);
    candidate.dns_queries=get64(wire+O_DNS_QUERIES);
    candidate.dns_local_responses=get64(wire+O_DNS_LOCAL);

    valid=semantic_validate(&candidate);
    if(valid!=SUITE_STATUS_OK)return valid;
    *record=candidate;
    return SUITE_STATUS_OK;
}

suite_status_result suite_status_validate(
    const uint8_t *wire,
    size_t length,
    uint64_t current_boot_sec,
    uint64_t current_boot_usec,
    uint64_t current_monotonic_ms,
    uint64_t max_age_ms,
    uint64_t previous_sequence,
    suite_status_pid_alive_fn pid_alive,
    void *pid_ctx,
    suite_status_record *record) {
    suite_status_record candidate;
    suite_status_result result=suite_status_decode(wire,length,&candidate);
    if(result!=SUITE_STATUS_OK)return result;

    if(candidate.boot_sec!=current_boot_sec||
       candidate.boot_usec!=current_boot_usec)
        return SUITE_STATUS_WRONG_BOOT;
    if(candidate.monotonic_ms>current_monotonic_ms)
        return SUITE_STATUS_TIME_WENT_BACKWARDS;
    if(current_monotonic_ms-candidate.monotonic_ms>max_age_ms)
        return SUITE_STATUS_STALE;
    if(candidate.sequence<=previous_sequence)
        return SUITE_STATUS_REPLAYED_SEQUENCE;
    if(!pid_alive||pid_alive(pid_ctx,candidate.writer_pid)!=1)
        return SUITE_STATUS_DEAD_WRITER;

    if(record)*record=candidate;
    return SUITE_STATUS_OK;
}

const char *suite_status_result_name(suite_status_result result) {
    switch(result){
    case SUITE_STATUS_OK:return "OK";
    case SUITE_STATUS_BAD_SIZE:return "BAD_SIZE";
    case SUITE_STATUS_BAD_MAGIC:return "BAD_MAGIC";
    case SUITE_STATUS_BAD_VERSION:return "BAD_VERSION";
    case SUITE_STATUS_BAD_CHECKSUM:return "BAD_CHECKSUM";
    case SUITE_STATUS_BAD_RESERVED:return "BAD_RESERVED";
    case SUITE_STATUS_BAD_BOOT_TIME:return "BAD_BOOT_TIME";
    case SUITE_STATUS_BAD_PID:return "BAD_PID";
    case SUITE_STATUS_BAD_GLOBAL_STATE:return "BAD_GLOBAL_STATE";
    case SUITE_STATUS_BAD_FIREWALL_STATE:return "BAD_FIREWALL_STATE";
    case SUITE_STATUS_BAD_FIREWALL_ASSURANCE:return "BAD_FIREWALL_ASSURANCE";
    case SUITE_STATUS_BAD_DNS_STATE:return "BAD_DNS_STATE";
    case SUITE_STATUS_BAD_COMBINATION:return "BAD_COMBINATION";
    case SUITE_STATUS_BAD_HEARTBEAT:return "BAD_HEARTBEAT";
    case SUITE_STATUS_BAD_SEQUENCE:return "BAD_SEQUENCE";
    case SUITE_STATUS_WRONG_BOOT:return "WRONG_BOOT";
    case SUITE_STATUS_DEAD_WRITER:return "DEAD_WRITER";
    case SUITE_STATUS_REPLAYED_SEQUENCE:return "REPLAYED_SEQUENCE";
    case SUITE_STATUS_TIME_WENT_BACKWARDS:return "TIME_WENT_BACKWARDS";
    case SUITE_STATUS_STALE:return "STALE";
    default:return "UNKNOWN";
    }
}
