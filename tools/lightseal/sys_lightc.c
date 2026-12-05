/*
 * sys.h on lightc: each call is a system call or two, with no C library.
 */

#include "sys.h"

#include <lightc/result.h>
#include <lightc/syscall.h>

int sys_open(const char *path) {
    return (int)lc_kernel_open_file(path, O_RDONLY | O_CLOEXEC, 0);
}

int sys_create(const char *path, bool secret) {
    /* O_EXCL: -EEXIST for whatever is at path, with no symbolic link
     * followed. */
    return (int)lc_kernel_open_file(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, secret ? 0600 : 0666);
}

ptrdiff_t sys_read(int file, void *buffer, size_t count) {
    return (ptrdiff_t)lc_kernel_read_all(file, buffer, count);
}

int sys_write(int file, const void *buffer, size_t count) {
    const lc_sysret written = lc_kernel_write_all(file, buffer, count);
    if (written < 0) {
        return (int)written;
    }
    /* A file that takes no more bytes and names no error. */
    return (size_t)written == count ? 0 : -LC_ERR_IO;
}

int sys_close(int file) {
    return (int)lc_kernel_close_file(file);
}

void sys_remove(const char *path) {
    (void)lc_kernel_unlinkat(AT_FDCWD, path, 0);
}

bool sys_is_terminal(int file) {
    lc_termios modes;
    return lc_kernel_device_control(file, TCGETS, &modes) == 0;
}

void *sys_memory(size_t count) {
    void *memory = lc_kernel_map_memory(nullptr, count, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    return memory == MAP_FAILED ? nullptr : memory;
}

void sys_memory_free(void *memory, size_t count) {
    (void)lc_kernel_unmap_memory(memory, count);
}

const char *sys_error(int error) {
    /* The errors a tool that reads and writes files meets, in words;
     * lightc has the kernel's name for every other. */
    switch (-error) {
    case LC_ERR_NOENT:
        return "no such file or directory";
    case LC_ERR_ACCES:
        return "permission denied";
    case LC_ERR_EXIST:
        return "there is a file of that name already";
    case LC_ERR_ISDIR:
        return "it is a directory";
    case LC_ERR_NOTDIR:
        return "a part of the path is not a directory";
    case LC_ERR_NOSPC:
        return "no space left on the device";
    case LC_ERR_DQUOT:
        return "the disk quota is used up";
    case LC_ERR_FBIG:
        return "the file would be too large";
    case LC_ERR_ROFS:
        return "the file system is read-only";
    case LC_ERR_NOMEM:
        return "out of memory";
    case LC_ERR_IO:
        return "input/output error";
    case LC_ERR_PIPE:
        return "the reader of the pipe has gone";
    case LC_ERR_LOOP:
        return "too many symbolic links in the path";
    case LC_ERR_NAMETOOLONG:
        return "the name is too long";
    case LC_ERR_MFILE:
    case LC_ERR_NFILE:
        return "too many open files";
    default:
        return lc_error_name(-error);
    }
}
