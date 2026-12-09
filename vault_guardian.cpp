#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

extern "C" {
    // Locks process memory in RAM to prevent swap leaks (1 = success, 0 = failed).
    int lock_memory() {
        if (mlockall(MCL_CURRENT | MCL_FUTURE) == 0) {
            return 1;
        }
        return 0;
    }

    // Acquires a non-blocking exclusive lock on the ledger file.
    // Returns fd >= 0 on success, -1 on open() failure, -2 on flock() failure.
    int lock_ledger_file(const char *filepath) {
        if (!filepath) {
            return -1;
        }
        int fd = open(filepath, O_RDWR | O_CREAT, 0600);
        if (fd == -1) {
            return -1;
        }
        if (flock(fd, LOCK_EX | LOCK_NB) == -1) {
            close(fd);
            return -2;
        }
        return fd;
    }

    // Releases the exclusive lock and closes the file descriptor.
    void unlock_ledger_file(int fd) {
        if (fd >= 0) {
            flock(fd, LOCK_UN);
            close(fd);
        }
    }

    // Samples hardware/OS execution telemetry (monotonic ns, user/sys CPU us,
    // minor/major page faults, voluntary/involuntary context switches, and
    // Linux RAPL energy_uj if readable) into a caller-provided buffer.
    // Returns bytes written, or -1 on error.
    int sample_hw_telemetry(char *out_buf, int buf_len) {
        if (!out_buf || buf_len <= 0) {
            return -1;
        }
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        uint64_t mono_ns = (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;

        struct rusage ru;
        if (getrusage(RUSAGE_SELF, &ru) != 0) {
            return -1;
        }
        uint64_t utime_us = (uint64_t)ru.ru_utime.tv_sec * 1000000ULL + (uint64_t)ru.ru_utime.tv_usec;
        uint64_t stime_us = (uint64_t)ru.ru_stime.tv_sec * 1000000ULL + (uint64_t)ru.ru_stime.tv_usec;

        long long rapl_uj = -1;
        FILE *rf = fopen("/sys/class/powercap/intel-rapl/intel-rapl:0/energy_uj", "r");
        if (rf) {
            if (fscanf(rf, "%lld", &rapl_uj) != 1) {
                rapl_uj = -1;
            }
            fclose(rf);
        }

        int n = snprintf(
            out_buf,
            (size_t)buf_len,
            "{\"mono_ns\":%llu,\"utime_us\":%llu,\"stime_us\":%llu,\"minflt\":%ld,\"majflt\":%ld,\"nvcsw\":%ld,\"nivcsw\":%ld,\"rapl_uj\":%lld}",
            (unsigned long long)mono_ns,
            (unsigned long long)utime_us,
            (unsigned long long)stime_us,
            ru.ru_minflt,
            ru.ru_majflt,
            ru.ru_nvcsw,
            ru.ru_nivcsw,
            rapl_uj
        );
        if (n < 0 || n >= buf_len) {
            return -1;
        }
        return n;
    }
}