#define _POSIX_C_SOURCE 200809L
#include "suite_config.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#ifndef O_DIRECTORY
#define O_DIRECTORY 0
#endif
#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif

static int sync_directory_if_supported(int fd) {
    int saved;

    if (fsync(fd) == 0) return 0;
    saved = errno;
    if (saved == EINVAL) return 0;
#ifdef ENOTSUP
    if (saved == ENOTSUP) return 0;
#endif
#ifdef EOPNOTSUPP
    if (saved == EOPNOTSUPP) return 0;
#endif
    errno = saved;
    return -1;
}

static char *left(char *s) {
    while (*s && isspace((unsigned char)*s)) ++s;
    return s;
}

static void right(char *s) {
    size_t n = strlen(s);
    while (n && isspace((unsigned char)s[n - 1]))
        s[--n] = '\0';
}

static int parse_bool01(const char *s, uint8_t *out) {
    if (!strcmp(s, "0")) { *out = 0; return 0; }
    if (!strcmp(s, "1")) { *out = 1; return 0; }
    return -1;
}

static int valid_mode(const char *value) {
    return !strcmp(value, "allow_internet_except") ||
           !strcmp(value, "block_internet_except") ||
           !strcmp(value, "no_internet") ||
           !strcmp(value, "rules");
}

static const char *canonical_interface(const char *name) {
    if (!name) return NULL;
    if (!strcmp(name, "wlan0")) return "wlan0";
    if (!strcmp(name, "wlan1")) return "wlan1";
    if (!strcmp(name, "eth0")) return "eth0";
    if (!strcmp(name, "lo0")) return "lo0";
    return NULL;
}

static int valid_profile(const char *path) {
    /*
     * The PS5 runtime opens one shipped policy profile. Configuration selects
     * that canonical object; it never becomes a free-form filesystem path.
     */
    return path && strcmp(path, SUITE_DNS_CANONICAL_PROFILE) == 0;
}

void suite_config_defaults(suite_config *config) {
    if (!config) return;
    memset(config, 0, sizeof(*config));
    (void)snprintf(config->firewall_mode, sizeof(config->firewall_mode),
                   "%s", "allow_internet_except");
    config->reconcile_ms = 250u;
    config->block_wan = 1u;
    config->dns_enabled = 1u;
    (void)snprintf(config->dns_profile, sizeof(config->dns_profile),
                   "%s", SUITE_DNS_CANONICAL_PROFILE);
}

suite_config_result suite_config_parse(
    const char *text,
    size_t length,
    suite_config *config) {
    enum { SEC_NONE=0, SEC_SUITE, SEC_FIREWALL, SEC_DNS } section=SEC_NONE;
    int seen_suite=0,seen_firewall=0,seen_dns=0;
    int seen_suite_mode=0,seen_fw_mode=0,seen_reconcile=0,seen_debug=0,seen_block_wan=0;
    int seen_dns_enabled=0,seen_dns_profile=0;
    char *buffer,*cursor;
    suite_config candidate;

    if (!text || !config) return SUITE_CONFIG_SYNTAX;
    if (length > SUITE_CONFIG_MAX_BYTES) return SUITE_CONFIG_TOO_LARGE;
    if (memchr(text, '\0', length)) return SUITE_CONFIG_SYNTAX;

    buffer = malloc(length + 1u);
    if (!buffer) return SUITE_CONFIG_IO;
    memcpy(buffer, text, length);
    buffer[length] = '\0';
    suite_config_defaults(&candidate);

    cursor = buffer;
    while (*cursor) {
        char *line=cursor;
        char *nl=strchr(cursor,'\n');
        if(nl){*nl='\0';cursor=nl+1;}else cursor+=strlen(cursor);

        char *cr=strchr(line,'\r');
        if(cr){
            if(cr[1]!='\0'){free(buffer);return SUITE_CONFIG_SYNTAX;}
            *cr='\0';
        }
        char *comment=strpbrk(line,"#;");
        if(comment)*comment='\0';
        line=left(line);right(line);
        if(!*line)continue;

        if(*line=='['){
            size_t n=strlen(line);
            if(n<3||line[n-1]!=']'){free(buffer);return SUITE_CONFIG_SYNTAX;}
            line[n-1]='\0';
            char *name=left(line+1);right(name);
            if(!strcmp(name,"suite")){
                if(seen_suite){free(buffer);return SUITE_CONFIG_DUPLICATE_SECTION;}
                seen_suite=1;section=SEC_SUITE;
            }else if(!strcmp(name,"firewall")){
                if(seen_firewall){free(buffer);return SUITE_CONFIG_DUPLICATE_SECTION;}
                seen_firewall=1;section=SEC_FIREWALL;
            }else if(!strcmp(name,"dns")){
                if(seen_dns){free(buffer);return SUITE_CONFIG_DUPLICATE_SECTION;}
                seen_dns=1;section=SEC_DNS;
            }else{
                free(buffer);return SUITE_CONFIG_UNKNOWN_SECTION;
            }
            continue;
        }

        if(section==SEC_NONE){free(buffer);return SUITE_CONFIG_SYNTAX;}

        char *eq=strchr(line,'=');
        if(!eq){free(buffer);return SUITE_CONFIG_SYNTAX;}
        *eq='\0';
        char *key=left(line);right(key);
        char *value=left(eq+1);right(value);
        if(!*key||!*value){free(buffer);return SUITE_CONFIG_BAD_VALUE;}

        if(section==SEC_SUITE){
            if(strcmp(key,"mode")){free(buffer);return SUITE_CONFIG_UNKNOWN_KEY;}
            if(seen_suite_mode){free(buffer);return SUITE_CONFIG_DUPLICATE_KEY;}
            if(strcmp(value,"strict")){free(buffer);return SUITE_CONFIG_BAD_VALUE;}
            seen_suite_mode=1;
        }else if(section==SEC_FIREWALL){
            if(!strcmp(key,"mode")){
                if(seen_fw_mode){free(buffer);return SUITE_CONFIG_DUPLICATE_KEY;}
                if(!valid_mode(value)){free(buffer);return SUITE_CONFIG_BAD_VALUE;}
                (void)snprintf(candidate.firewall_mode,
                               sizeof(candidate.firewall_mode),"%s",value);
                seen_fw_mode=1;
            }else if(!strcmp(key,"reconcile_ms")){
                char *end=NULL;
                unsigned long parsed;
                if(seen_reconcile){free(buffer);return SUITE_CONFIG_DUPLICATE_KEY;}
                if(*value=='+'||*value=='-'){free(buffer);return SUITE_CONFIG_BAD_VALUE;}
                errno=0;parsed=strtoul(value,&end,10);
                if(errno||!end||*end||parsed<50u||parsed>5000u){
                    free(buffer);return SUITE_CONFIG_BAD_VALUE;
                }
                candidate.reconcile_ms=(uint32_t)parsed;
                seen_reconcile=1;
            }else if(!strcmp(key,"debug")){
                if(seen_debug){free(buffer);return SUITE_CONFIG_DUPLICATE_KEY;}
                if(parse_bool01(value,&candidate.firewall_debug)!=0){
                    free(buffer);return SUITE_CONFIG_BAD_VALUE;
                }
                seen_debug=1;
            }else if(!strcmp(key,"block_wan")){
                if(seen_block_wan){free(buffer);return SUITE_CONFIG_DUPLICATE_KEY;}
                if(!strcmp(value,"true")||!strcmp(value,"1")) candidate.block_wan=1u;
                else if(!strcmp(value,"false")||!strcmp(value,"0")) candidate.block_wan=0u;
                else {free(buffer);return SUITE_CONFIG_BAD_VALUE;}
                seen_block_wan=1;
            }else if(!strcmp(key,"trusted_interface")){
                const char *interface_name=canonical_interface(value);
                if(!interface_name){free(buffer);return SUITE_CONFIG_BAD_INTERFACE;}
                for(size_t i=0;i<candidate.trusted_interface_count;++i)
                    if(!strcmp(candidate.lan_interfaces[i],interface_name)){
                        free(buffer);return SUITE_CONFIG_DUPLICATE_INTERFACE;
                    }
                if(candidate.trusted_interface_count>=SUITE_CONFIG_MAX_INTERFACES){
                    free(buffer);return SUITE_CONFIG_TOO_MANY_INTERFACES;
                }
                (void)snprintf(
                    candidate.lan_interfaces[candidate.trusted_interface_count++],
                    SUITE_CONFIG_INTERFACE_MAX+1u,"%s",interface_name);
            }else{
                free(buffer);return SUITE_CONFIG_UNKNOWN_KEY;
            }
        }else if(section==SEC_DNS){
            if(!strcmp(key,"enabled")){
                if(seen_dns_enabled){free(buffer);return SUITE_CONFIG_DUPLICATE_KEY;}
                if(parse_bool01(value,&candidate.dns_enabled)!=0){
                    free(buffer);return SUITE_CONFIG_BAD_VALUE;
                }
                seen_dns_enabled=1;
            }else if(!strcmp(key,"profile")){
                if(seen_dns_profile){free(buffer);return SUITE_CONFIG_DUPLICATE_KEY;}
                if(!valid_profile(value)){free(buffer);return SUITE_CONFIG_BAD_VALUE;}
                (void)snprintf(candidate.dns_profile,
                               sizeof(candidate.dns_profile),"%s",
                               SUITE_DNS_CANONICAL_PROFILE);
                seen_dns_profile=1;
            }else{
                free(buffer);return SUITE_CONFIG_UNKNOWN_KEY;
            }
        }
    }

    free(buffer);
    if(!seen_suite||!seen_firewall||!seen_dns||
       !seen_suite_mode||!seen_fw_mode||!seen_dns_enabled)
        return SUITE_CONFIG_MISSING_REQUIRED;

    *config=candidate;
    return SUITE_CONFIG_OK;
}

suite_config_result suite_config_load_file(
    const char *path,
    suite_config *config) {
    int fd;
    struct stat st;
    char *buffer;
    size_t total=0;
    suite_config_result result;

    if(!path||!config)return SUITE_CONFIG_SYNTAX;

    fd=open(path,O_RDONLY|O_NOFOLLOW|O_NONBLOCK);
    if(fd<0)return SUITE_CONFIG_IO;

    if(fstat(fd,&st)!=0||!S_ISREG(st.st_mode)||st.st_nlink!=1||
       st.st_size<0||(uintmax_t)st.st_size>SUITE_CONFIG_MAX_BYTES){
        int saved=errno?errno:EINVAL;
        (void)close(fd);errno=saved;return SUITE_CONFIG_IO;
    }

    size_t expected=(size_t)st.st_size;
    buffer=malloc(expected+1u);
    if(!buffer){(void)close(fd);return SUITE_CONFIG_IO;}

    while(total<expected){
        ssize_t n=read(fd,buffer+total,expected-total);
        if(n<0){
            if(errno==EINTR)continue;
            int saved=errno;
            free(buffer);(void)close(fd);errno=saved;return SUITE_CONFIG_IO;
        }
        if(n==0){
            free(buffer);(void)close(fd);errno=EIO;return SUITE_CONFIG_IO;
        }
        total+=(size_t)n;
    }

    {
        char extra;
        ssize_t tail;
        do{tail=read(fd,&extra,1);}while(tail<0&&errno==EINTR);
        int saved=tail<0?errno:0;
        if(close(fd)!=0&&tail==0){tail=-1;saved=errno;}
        if(tail!=0){
            free(buffer);errno=saved?saved:EFBIG;return SUITE_CONFIG_IO;
        }
    }

    buffer[expected]='\0';
    result=suite_config_parse(buffer,expected,config);
    free(buffer);
    return result;
}

suite_config_result suite_config_render_firewall(
    const suite_config *config,
    char *out,
    size_t out_capacity,
    size_t *out_length) {
    size_t used=0;
    int n;

    if(out_length)*out_length=0;
    if(!config||!out||!out_capacity)return SUITE_CONFIG_PROJECTION_FAILED;

#define APPEND(...) do { \
    n=snprintf(out+used,out_capacity-used,__VA_ARGS__); \
    if(n<0||(size_t)n>=out_capacity-used)return SUITE_CONFIG_PROJECTION_FAILED; \
    used+=(size_t)n; \
} while(0)

    APPEND("[firewall]\n");
    APPEND("mode=%s\n",config->firewall_mode);
    APPEND("reconcile_ms=%u\n",(unsigned)config->reconcile_ms);
    APPEND("debug=%u\n",(unsigned)config->firewall_debug);
    APPEND("block_wan=%s\n",config->block_wan?"true":"false");
    for(size_t i=0;i<config->trusted_interface_count;++i)
        APPEND("trusted_interface=%s\n",config->lan_interfaces[i]);

#undef APPEND
    if(out_length)*out_length=used;
    return SUITE_CONFIG_OK;
}

static int write_projection(FILE *stream,const char *data,size_t length){
    if(!stream||(!data&&length))return -1;
    if(length&&fwrite(data,1,length,stream)!=length)return -1;
    if(fflush(stream)!=0)return -1;
    if(fsync(fileno(stream))!=0)return -1;
    return 0;
}

suite_config_result suite_config_write_firewall_projection(
    const suite_config *config,
    const char *directory,
    const char *filename) {
    char rendered[1024];
    size_t length=0;
    char tmpname[128] = {0};
    struct timespec now;
    int dfd=-1,fd=-1;
    FILE *stream=NULL;
    suite_config_result result=SUITE_CONFIG_PROJECTION_FAILED;

    if(!config||!directory||!filename||!strchr(filename,'.')||
       strchr(filename,'/')||strlen(filename)>64u)
        return SUITE_CONFIG_PROJECTION_FAILED;

    if(suite_config_render_firewall(
            config,rendered,sizeof(rendered),&length)!=SUITE_CONFIG_OK)
        return SUITE_CONFIG_PROJECTION_FAILED;

    dfd=open(directory,O_RDONLY|O_DIRECTORY|O_NOFOLLOW);
    if(dfd<0)return SUITE_CONFIG_PROJECTION_FAILED;
    {
        struct stat st;
        if(fstat(dfd,&st)!=0||!S_ISDIR(st.st_mode))
            goto done;
    }

    if(clock_gettime(CLOCK_MONOTONIC,&now)!=0)goto done;
    {
        int n=snprintf(
            tmpname,sizeof(tmpname),
            ".nanosuite-firewall.%ld.%lld.%09ld.tmp",
            (long)getpid(),(long long)now.tv_sec,now.tv_nsec);
        if(n<0||(size_t)n>=sizeof(tmpname))goto done;
    }

    fd=openat(dfd,tmpname,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0600);
    if(fd<0)goto done;
    {
        struct stat st;
        if(fstat(fd,&st)!=0||!S_ISREG(st.st_mode)||st.st_nlink!=1)
            goto done;
    }

    stream=fdopen(fd,"wb");
    if(!stream)goto done;
    fd=-1;
    if(write_projection(stream,rendered,length)!=0)goto done;
    if(fclose(stream)!=0){stream=NULL;goto done;}
    stream=NULL;

    if(renameat(dfd,tmpname,dfd,filename)!=0)goto done;
    if(sync_directory_if_supported(dfd)!=0)goto done;
    result=SUITE_CONFIG_OK;

done:
    if(stream)(void)fclose(stream);
    if(fd>=0)(void)close(fd);
    if(result!=SUITE_CONFIG_OK&&tmpname[0])
        (void)unlinkat(dfd,tmpname,0);
    (void)close(dfd);
    return result;
}

const char *suite_config_result_name(suite_config_result result) {
    switch(result){
    case SUITE_CONFIG_OK:return "OK";
    case SUITE_CONFIG_IO:return "IO";
    case SUITE_CONFIG_TOO_LARGE:return "TOO_LARGE";
    case SUITE_CONFIG_SYNTAX:return "SYNTAX";
    case SUITE_CONFIG_UNKNOWN_SECTION:return "UNKNOWN_SECTION";
    case SUITE_CONFIG_UNKNOWN_KEY:return "UNKNOWN_KEY";
    case SUITE_CONFIG_DUPLICATE_SECTION:return "DUPLICATE_SECTION";
    case SUITE_CONFIG_DUPLICATE_KEY:return "DUPLICATE_KEY";
    case SUITE_CONFIG_BAD_VALUE:return "BAD_VALUE";
    case SUITE_CONFIG_BAD_INTERFACE:return "BAD_INTERFACE";
    case SUITE_CONFIG_DUPLICATE_INTERFACE:return "DUPLICATE_INTERFACE";
    case SUITE_CONFIG_TOO_MANY_INTERFACES:return "TOO_MANY_INTERFACES";
    case SUITE_CONFIG_MISSING_REQUIRED:return "MISSING_REQUIRED";
    case SUITE_CONFIG_PROJECTION_FAILED:return "PROJECTION_FAILED";
    default:return "UNKNOWN";
    }
}
