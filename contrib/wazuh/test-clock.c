/* A wall clock check.sh can move, for its test manager only: preloaded
 * (LD_PRELOAD) into the manager's processes, it shifts the realtime clock
 * by the seconds written in /tmp/neodesk-test-clock (inside Wazuh's
 * chroot that is /var/ossec/tmp/neodesk-test-clock), and does nothing
 * while the file is missing. clock.py uses it to put the manager on a
 * weekday or a weekend, by day or at night, whatever the day of the run.
 *
 *   cc -shared -fPIC -O2 -fno-stack-protector -o test-clock.so test-clock.c
 *
 * It calls the system call itself and parses the number by hand, so it
 * needs no symbol newer than glibc 2.2.5 and loads into the images of
 * every Wazuh version CI tests. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

static long cached, checked = -1;

static long offset(long now) {
    if (now == checked) return cached; /* read the file at most once a second */
    checked = now;
    cached = 0;
    char buf[32];
    int fd = open("/tmp/neodesk-test-clock", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    ssize_t n = read(fd, buf, sizeof buf);
    close(fd);
    long v = 0, sign = 1;
    ssize_t i = 0;
    if (n > 0 && buf[0] == '-') { sign = -1; i = 1; }
    for (; i < n && buf[i] >= '0' && buf[i] <= '9'; i++) v = v * 10 + (buf[i] - '0');
    cached = sign * v;
    return cached;
}

int clock_gettime(clockid_t id, struct timespec *ts) {
    int r = (int)syscall(SYS_clock_gettime, id, ts);
    if (r == 0 && (id == CLOCK_REALTIME || id == CLOCK_REALTIME_COARSE)) ts->tv_sec += offset(ts->tv_sec);
    return r;
}

int gettimeofday(struct timeval *tv, void *tz) {
    struct timespec ts;
    int r = clock_gettime(CLOCK_REALTIME, &ts);
    if (r == 0 && tv) {
        tv->tv_sec = ts.tv_sec;
        tv->tv_usec = ts.tv_nsec / 1000;
    }
    (void)tz;
    return r;
}

time_t time(time_t *t) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    if (t) *t = ts.tv_sec;
    return ts.tv_sec;
}
