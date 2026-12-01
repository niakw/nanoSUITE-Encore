#define _POSIX_C_SOURCE 200809L
#include "suite_status_ps5.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef O_DIRECTORY
#define O_DIRECTORY 0
#endif
#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif

static int write_all(int fd,const uint8_t *data,size_t length) {
    while(length){
        ssize_t n=write(fd,data,length);
        if(n<0){
            if(errno==EINTR)continue;
            return -1;
        }
        if(n==0)return -1;
        data+=(size_t)n;
        length-=(size_t)n;
    }
    return 0;
}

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

static int open_directory(const suite_status_ps5_context *ctx) {
    int fd;
    struct stat st;

    fd=open(ctx->directory,O_RDONLY|O_DIRECTORY|O_NOFOLLOW);
    if(fd<0)return -1;
    if(fstat(fd,&st)!=0||!S_ISDIR(st.st_mode)){
        (void)close(fd);
        return -1;
    }
    return fd;
}

int suite_status_ps5_init(
    suite_status_ps5_context *ctx,
    const char *directory,
    const char *filename,
    uint64_t boot_sec,
    uint64_t boot_usec,
    uint32_t heartbeat_ms) {
    if(!ctx||!directory||!filename||strchr(filename,'/')||
       boot_sec==0||boot_usec>=1000000u||
       heartbeat_ms<50u||heartbeat_ms>5000u)
        return -1;

    memset(ctx,0,sizeof(*ctx));
    if(snprintf(ctx->directory,sizeof(ctx->directory),"%s",directory)<0||
       strlen(directory)>=sizeof(ctx->directory)||
       snprintf(ctx->filename,sizeof(ctx->filename),"%s",filename)<0||
       strlen(filename)>=sizeof(ctx->filename))
        return -1;

    ctx->boot_sec=boot_sec;
    ctx->boot_usec=boot_usec;
    ctx->heartbeat_ms=heartbeat_ms;
    return 0;
}

int suite_status_ps5_publish(
    const suite_status_ps5_context *ctx,
    const suite_status_record *record) {
    uint8_t wire[SUITE_STATUS_WIRE_SIZE];
    suite_status_record copy;
    char temp[128] = {0};
    int dfd=-1,fd=-1,rc=-1;

    if(!ctx||!record)return -1;
    copy=*record;
    copy.boot_sec=ctx->boot_sec;
    copy.boot_usec=ctx->boot_usec;
    copy.writer_pid=(uint32_t)getpid();
    copy.heartbeat_ms=ctx->heartbeat_ms;

    if(suite_status_encode(&copy,wire)!=SUITE_STATUS_OK)return -1;
    dfd=open_directory(ctx);
    if(dfd<0)return -1;

    {
        int n=snprintf(
            temp,sizeof(temp),".status.%u.%llu.%llu.%llu.tmp",
            (unsigned)copy.writer_pid,
            (unsigned long long)copy.boot_sec,
            (unsigned long long)copy.monotonic_ms,
            (unsigned long long)copy.sequence);
        if(n<0||(size_t)n>=sizeof(temp))
            goto done;
    }

    fd=openat(dfd,temp,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0600);
    if(fd<0)goto done;
    {
        struct stat st;
        if(fstat(fd,&st)!=0||!S_ISREG(st.st_mode)||st.st_nlink!=1)
            goto done;
    }
    if(write_all(fd,wire,sizeof(wire))!=0||fsync(fd)!=0)goto done;
    if(close(fd)!=0){fd=-1;goto done;}
    fd=-1;

    if(renameat(dfd,temp,dfd,ctx->filename)!=0)goto done;
    if(sync_directory_if_supported(dfd)!=0)goto done;
    rc=0;

done:
    if(fd>=0)(void)close(fd);
    if(rc!=0&&dfd>=0&&temp[0])
        (void)unlinkat(dfd,temp,0);
    if(dfd>=0)(void)close(dfd);
    return rc;
}

int suite_status_ps5_remove(const suite_status_ps5_context *ctx) {
    int dfd;
    int rc=0;

    if(!ctx)return -1;
    dfd=open_directory(ctx);
    if(dfd<0)return -1;

    if(unlinkat(dfd,ctx->filename,0)!=0&&errno!=ENOENT)
        rc=-1;
    if(rc==0&&sync_directory_if_supported(dfd)!=0)
        rc=-1;
    if(close(dfd)!=0&&rc==0)
        rc=-1;
    return rc;
}
