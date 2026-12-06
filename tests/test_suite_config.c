#define _POSIX_C_SOURCE 200809L
#include "../src/suite_config.h"

#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static const char good[] =
    "[suite]\n"
    "mode=strict\n"
    "[firewall]\n"
    "mode=allow_internet_except\n"
    "reconcile_ms=250\n"
    "debug=0\n"
    "trusted_interface=wlan0\n"
    "trusted_interface=eth0\n"
    "[dns]\n"
    "enabled=1\n"
    "profile=/data/nanosuite/nanodns4096.ini\n";

static void test_parse_and_render(void){
    suite_config cfg;
    char out[1024];
    size_t length=0;

    assert(suite_config_parse(good,sizeof(good)-1,&cfg)==SUITE_CONFIG_OK);
    assert(!strcmp(cfg.firewall_mode,"allow_internet_except"));
    assert(cfg.reconcile_ms==250);
    assert(cfg.firewall_debug==0);
    assert(cfg.block_wan==1u);
    assert(cfg.trusted_interface_count==2);
    assert(!strcmp(cfg.lan_interfaces[0],"wlan0"));
    assert(!strcmp(cfg.lan_interfaces[1],"eth0"));
    assert(cfg.dns_enabled==1);
    assert(!strcmp(cfg.dns_profile,"/data/nanosuite/nanodns4096.ini"));

    assert(suite_config_render_firewall(
        &cfg,out,sizeof(out),&length)==SUITE_CONFIG_OK);
    assert(length==strlen(out));
    assert(strstr(out,"[firewall]\n"));
    assert(strstr(out,"mode=allow_internet_except\n"));
    assert(strstr(out,"block_wan=true\n"));
    assert(strstr(out,"trusted_interface=wlan0\n"));
    assert(!strstr(out,"[dns]"));
    assert(!strstr(out,"[suite]"));
}

static void test_strict_rejections(void){
    suite_config cfg;
    static const char unknown[] =
        "[suite]\nmode=strict\n[firewall]\nmode=no_internet\n"
        "[dns]\nenabled=1\n[other]\nx=1\n";
    static const char bad_profile[] =
        "[suite]\nmode=strict\n[firewall]\nmode=no_internet\n"
        "[dns]\nenabled=1\nprofile=/data/nanodns/nanodns.ini\n";
    static const char nested_profile[] =
        "[suite]\nmode=strict\n[firewall]\nmode=no_internet\n"
        "[dns]\nenabled=1\nprofile=/data/nanosuite/profiles/custom.ini\n";
    static const char arbitrary_profile[] =
        "[suite]\nmode=strict\n[firewall]\nmode=no_internet\n"
        "[dns]\nenabled=1\nprofile=/data/nanosuite/custom.ini\n";
    static const char missing[] =
        "[suite]\nmode=strict\n[firewall]\nmode=no_internet\n";
    static const char duplicate_iface[] =
        "[suite]\nmode=strict\n[firewall]\nmode=no_internet\n"
        "trusted_interface=wlan0\ntrusted_interface=wlan0\n"
        "[dns]\nenabled=0\n";
    static const char arbitrary_iface[] =
        "[suite]\nmode=strict\n[firewall]\nmode=no_internet\n"
        "trusted_interface=custom0\n"
        "[dns]\nenabled=0\n";
    static const char strict_firewall[] =
        "[suite]\nmode=strict\n[firewall]\nmode=strict\n"
        "[dns]\nenabled=1\n";

    static const char observe_firewall[] =
        "[suite]\nmode=strict\n[firewall]\nmode=observe\n"
        "[dns]\nenabled=0\n";
    assert(suite_config_parse(unknown,sizeof(unknown)-1,&cfg)
           ==SUITE_CONFIG_UNKNOWN_SECTION);
    assert(suite_config_parse(bad_profile,sizeof(bad_profile)-1,&cfg)
           ==SUITE_CONFIG_BAD_VALUE);
    assert(suite_config_parse(nested_profile,sizeof(nested_profile)-1,&cfg)
           ==SUITE_CONFIG_BAD_VALUE);
    assert(suite_config_parse(arbitrary_profile,sizeof(arbitrary_profile)-1,&cfg)
           ==SUITE_CONFIG_BAD_VALUE);
    assert(suite_config_parse(missing,sizeof(missing)-1,&cfg)
           ==SUITE_CONFIG_MISSING_REQUIRED);
    assert(suite_config_parse(duplicate_iface,sizeof(duplicate_iface)-1,&cfg)
           ==SUITE_CONFIG_DUPLICATE_INTERFACE);
    assert(suite_config_parse(arbitrary_iface,sizeof(arbitrary_iface)-1,&cfg)
           ==SUITE_CONFIG_BAD_INTERFACE);
    assert(suite_config_parse(strict_firewall,sizeof(strict_firewall)-1,&cfg)
           ==SUITE_CONFIG_BAD_VALUE);
    assert(suite_config_parse(observe_firewall,sizeof(observe_firewall)-1,&cfg)
           ==SUITE_CONFIG_BAD_VALUE);
}

static void test_atomic_projection(void){
    char dir[]="/tmp/nanosuite-config-XXXXXX";
    char path[512];
    suite_config cfg;
    FILE *fp;
    char bytes[1024];
    size_t n;

    assert(mkdtemp(dir)!=NULL);
    assert(suite_config_parse(good,sizeof(good)-1,&cfg)==SUITE_CONFIG_OK);

    /*
     * A stale temp from the old PID-only naming scheme must not block a new
     * atomic projection after a crash/PID reuse.
     */
    char stale[512];
    assert(snprintf(
        stale,sizeof(stale),"%s/.nanosuite-firewall.%ld.tmp",
        dir,(long)getpid())>0);
    int stale_fd=open(stale,O_WRONLY|O_CREAT|O_EXCL,0600);
    assert(stale_fd>=0);
    assert(close(stale_fd)==0);

    assert(suite_config_write_firewall_projection(
        &cfg,dir,"nanofirewall.ini")==SUITE_CONFIG_OK);

    (void)snprintf(path,sizeof(path),"%s/nanofirewall.ini",dir);
    fp=fopen(path,"rb");assert(fp);
    n=fread(bytes,1,sizeof(bytes)-1,fp);
    fclose(fp);bytes[n]='\0';

    assert(strstr(bytes,"mode=allow_internet_except"));
    assert(strstr(bytes,"trusted_interface=wlan0"));
    assert(!strstr(bytes,"[dns]"));

    assert(unlink(path)==0);
    assert(unlink(stale)==0);
    assert(rmdir(dir)==0);
}

static void test_file_loader_rejects_aliasing(void){
    char dir[]="/tmp/nanosuite-global-config-XXXXXX";
    char path[512],hard[512],sym[512];
    suite_config cfg;

    assert(mkdtemp(dir)!=NULL);
    assert(snprintf(path,sizeof(path),"%s/nanosuite.ini",dir)>0);
    assert(snprintf(hard,sizeof(hard),"%s/hard.ini",dir)>0);
    assert(snprintf(sym,sizeof(sym),"%s/sym.ini",dir)>0);

    int fd=open(path,O_WRONLY|O_CREAT|O_EXCL,0600);
    assert(fd>=0);
    assert(write(fd,good,sizeof(good)-1)==(ssize_t)(sizeof(good)-1));
    assert(close(fd)==0);

    assert(suite_config_load_file(path,&cfg)==SUITE_CONFIG_OK);

    assert(link(path,hard)==0);
    assert(suite_config_load_file(path,&cfg)==SUITE_CONFIG_IO);
    assert(unlink(hard)==0);

    assert(symlink(path,sym)==0);
    assert(suite_config_load_file(sym,&cfg)==SUITE_CONFIG_IO);
    assert(unlink(sym)==0);

    assert(suite_config_load_file(path,&cfg)==SUITE_CONFIG_OK);
    assert(unlink(path)==0);
    assert(rmdir(dir)==0);
}

static void test_block_wan_projection(void){
    suite_config cfg;
    char out[1024]; size_t length=0;
    const char *off="[suite]\nmode=strict\n[firewall]\nmode=allow_internet_except\nblock_wan=false\n[dns]\nenabled=1\n";
    const char *forced="[suite]\nmode=strict\n[firewall]\nmode=no_internet\nblock_wan=false\n[dns]\nenabled=1\n";
    const char *bad="[suite]\nmode=strict\n[firewall]\nmode=allow_internet_except\nblock_wan=maybe\n[dns]\nenabled=1\n";
    const char *dup="[suite]\nmode=strict\n[firewall]\nmode=allow_internet_except\nblock_wan=true\nblock_wan=false\n[dns]\nenabled=1\n";
    assert(suite_config_parse(off,strlen(off),&cfg)==SUITE_CONFIG_OK && !cfg.block_wan);
    assert(suite_config_render_firewall(&cfg,out,sizeof(out),&length)==SUITE_CONFIG_OK);
    assert(strstr(out,"block_wan=false\n"));
    assert(suite_config_parse(forced,strlen(forced),&cfg)==SUITE_CONFIG_OK);
    assert(suite_config_render_firewall(&cfg,out,sizeof(out),&length)==SUITE_CONFIG_OK);
    assert(strstr(out,"mode=no_internet\n") && strstr(out,"block_wan=false\n"));
    assert(suite_config_parse(bad,strlen(bad),&cfg)==SUITE_CONFIG_BAD_VALUE);
    assert(suite_config_parse(dup,strlen(dup),&cfg)==SUITE_CONFIG_DUPLICATE_KEY);
}

int main(void){
    test_block_wan_projection();
    test_parse_and_render();
    test_strict_rejections();
    test_atomic_projection();
    test_file_loader_rejects_aliasing();
    puts("suite config tests: OK");
    return 0;
}
