/*
 * sys.h on the C library, for ./configure hosted (docs/testing.md,
 * Hosted): the same calls as sys_lightc.c makes, through libc, and memory
 * from calloc, of the exact size, so that AddressSanitizer sees what is
 * read or written past it.
 */

#define _GNU_SOURCE

#include "sys.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int sys_open(const char *path) {
    const int file = open(path, O_RDONLY | O_CLOEXEC);
    return file < 0 ? -errno : file;
}

int sys_create(const char *path, bool secret) {
    const int file = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, secret ? 0600 : 0666);
    return file < 0 ? -errno : file;
}

ptrdiff_t sys_read(int file, void *buffer, size_t count) {
    uint8_t *out = buffer;
    size_t done = 0;
    while (done < count) {
        const ssize_t got = read(file, out + done, count - done);
        if (got < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -errno;
        }
        if (got == 0) {
            break;
        }
        done += (size_t)got;
    }
    return (ptrdiff_t)done;
}

int sys_write(int file, const void *buffer, size_t count) {
    const uint8_t *in = buffer;
    size_t done = 0;
    while (done < count) {
        const ssize_t put = write(file, in + done, count - done);
        if (put < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -errno;
        }
        if (put == 0) {
            return -EIO;
        }
        done += (size_t)put;
    }
    return 0;
}

int sys_close(int file) {
    return close(file) < 0 ? -errno : 0;
}

void sys_remove(const char *path) {
    (void)unlink(path);
}

bool sys_is_terminal(int file) {
    return isatty(file) == 1;
}

void *sys_memory(size_t count) {
    return calloc(1, count);
}

void sys_memory_free(void *memory, size_t count) {
    (void)count;
    free(memory);
}

const char *sys_error(int error) {
    return strerror(-error);
}
