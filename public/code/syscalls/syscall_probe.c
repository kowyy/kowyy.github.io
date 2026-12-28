/* Measurements used in the article. Linux x86-64.
 * gcc -O2 -Wall -Wextra syscall_probe.c -o syscall_probe && ./syscall_probe */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec * 1e9 + (double)t.tv_nsec;
}
static int cmp(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}
__attribute__((noinline)) static long plain(long x) { __asm__ volatile("" : "+r"(x)); return x; }

/* write(2) without libc: number in rax, arguments in rdi, rsi, rdx */
static long raw_write(int fd, const void *buf, size_t n) {
    long ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(1L), "D"((long)fd), "S"(buf), "d"(n) : "rcx", "r11", "memory");
    return ret;
}

#define MEDIAN(out, reps, body)                         \
    do {                                                \
        double v_[11];                                  \
        for (int k_ = 0; k_ < 11; ++k_) {               \
            double t_ = now();                          \
            for (long i_ = 0; i_ < (reps); ++i_) body;  \
            v_[k_] = (now() - t_) / (double)(reps);     \
        }                                               \
        qsort(v_, 11, sizeof *v_, cmp);                 \
        (out) = v_[5];                                  \
    } while (0)

int main(void) {
    double ns;
    volatile long sink = 0;
    struct timespec ts;
    int null = open("/dev/null", O_WRONLY);
    MEDIAN(ns, 2000000, sink += plain(i_));
    printf("function call            %8.1f ns\n", ns);
    MEDIAN(ns, 500000, clock_gettime(CLOCK_MONOTONIC, &ts));
    printf("clock_gettime (vDSO)     %8.1f ns\n", ns);
    MEDIAN(ns, 200000, syscall(SYS_getppid));
    printf("getppid                  %8.1f ns\n", ns);
    MEDIAN(ns, 200000, sink += raw_write(null, "x", 1));
    printf("write 1 B to /dev/null   %8.1f ns\n", ns);

    /* a 1 MiB log read with different buffer sizes, page cache warm */
    char path[] = "/tmp/syscall_probe_XXXXXX";
    int fd = mkstemp(path);
    enum { SIZE = 1 << 20 };
    char *data = malloc(SIZE);
    for (int i = 0; i < SIZE; ++i) data[i] = i % 16 == 15 ? '\n' : '1';
    if (write(fd, data, SIZE) != SIZE) return 1;
    for (int size = 1; size <= 65536; size *= 4) {
        double v[5];
        for (int k = 0; k < 5; ++k) {
            lseek(fd, 0, SEEK_SET);
            double t = now();
            ssize_t n;
            long lines = 0;
            while ((n = read(fd, data, (size_t)size)) > 0)
                for (ssize_t i = 0; i < n; ++i) lines += data[i] == '\n';
            sink += lines;
            v[k] = (now() - t) / 1e6;
        }
        qsort(v, 5, sizeof *v, cmp);
        printf("read buffer %6d B      %8.3f ms  %8d calls\n", size, v[2], SIZE / size + 1);
    }
    close(fd);
    unlink(path);
    (void)sink;
    return 0;
}
