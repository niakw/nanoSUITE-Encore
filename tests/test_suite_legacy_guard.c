#define _POSIX_C_SOURCE 200809L
#include "../src/suite_legacy_guard.h"

#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static void test_missing_is_clear(void) {
    char path[128];
    (void)snprintf(path, sizeof(path),
                   "/tmp/nanosuite-legacy-missing-%ld.lock", (long)getpid());
    (void)unlink(path);
    assert(suite_legacy_lock_probe(path) == SUITE_LEGACY_CLEAR);
}

static void test_stale_unlocked_file_is_clear(void) {
    char path[]="/tmp/nanosuite-legacy-stale-XXXXXX";
    int fd=mkstemp(path);
    assert(fd>=0);
    assert(close(fd)==0);
    assert(suite_legacy_lock_probe(path) == SUITE_LEGACY_CLEAR);
    assert(unlink(path)==0);
}

static void test_active_record_lock_is_detected(void) {
    char path[]="/tmp/nanosuite-legacy-active-XXXXXX";
    int fd=mkstemp(path);
    int ready[2], done[2];
    pid_t child;
    char byte;

    assert(fd>=0);
    assert(close(fd)==0);
    assert(pipe(ready)==0);
    assert(pipe(done)==0);

    child=fork();
    assert(child>=0);
    if(child==0){
        struct flock lock={0};
        int child_fd=open(path,O_RDWR);
        if(child_fd<0)_exit(20);
        lock.l_type=F_WRLCK;
        lock.l_whence=SEEK_SET;
        if(fcntl(child_fd,F_SETLK,&lock)!=0)_exit(21);
        if(write(ready[1],"R",1)!=1)_exit(22);
        if(read(done[0],&byte,1)!=1)_exit(23);
        (void)close(child_fd);
        _exit(0);
    }

    assert(close(ready[1])==0);
    assert(close(done[0])==0);
    assert(read(ready[0],&byte,1)==1);
    assert(suite_legacy_lock_probe(path) == SUITE_LEGACY_ACTIVE);
    assert(write(done[1],"D",1)==1);
    assert(close(ready[0])==0);
    assert(close(done[1])==0);

    int status=0;
    assert(waitpid(child,&status,0)==child);
    assert(WIFEXITED(status));
    assert(WEXITSTATUS(status)==0);
    assert(suite_legacy_lock_probe(path) == SUITE_LEGACY_CLEAR);
    assert(unlink(path)==0);
}

static void test_symlink_is_unproven(void) {
    char target[]="/tmp/nanosuite-legacy-target-XXXXXX";
    char linkpath[160];
    int fd=mkstemp(target);
    assert(fd>=0);
    assert(close(fd)==0);
    (void)snprintf(linkpath,sizeof(linkpath),"%s-link",target);
    (void)unlink(linkpath);
    assert(symlink(target,linkpath)==0);
    assert(suite_legacy_lock_probe(linkpath) == SUITE_LEGACY_UNPROVEN);
    assert(unlink(linkpath)==0);
    assert(unlink(target)==0);
}

static void test_multiple_links_are_unproven(void) {
    char path[]="/tmp/nanosuite-legacy-hardlink-XXXXXX";
    char alias[160];
    int fd=mkstemp(path);
    assert(fd>=0);
    assert(close(fd)==0);
    (void)snprintf(alias,sizeof(alias),"%s-alias",path);
    (void)unlink(alias);
    assert(link(path,alias)==0);
    assert(suite_legacy_lock_probe(path) == SUITE_LEGACY_UNPROVEN);
    assert(unlink(alias)==0);
    assert(unlink(path)==0);
}

int main(void) {
    test_missing_is_clear();
    test_stale_unlocked_file_is_clear();
    test_active_record_lock_is_detected();
    test_symlink_is_unproven();
    test_multiple_links_are_unproven();
    assert(suite_legacy_lock_probe(NULL) == SUITE_LEGACY_UNPROVEN);
    assert(suite_legacy_lock_probe("") == SUITE_LEGACY_UNPROVEN);
    puts("legacy resident guard tests: OK");
    return 0;
}
