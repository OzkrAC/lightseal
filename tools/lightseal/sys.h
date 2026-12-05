/*
 * What the lightseal tool asks of the system: files, memory, and whether
 * a file is a terminal.
 *
 * sys_lightc.c gives it on lightc, with no C library, which is how the
 * tool is shipped. sys_hosted.c gives it on the C library, for
 * ./configure hosted, where the sanitizers' runtimes need one and where
 * memory from malloc lets AddressSanitizer see the first byte read or
 * written past a buffer. main.c is the same for both.
 *
 * A call that can fail returns a negative number when it does, and
 * sys_error makes words of it.
 */

#ifndef LIGHTSEAL_TOOL_SYS_H
#define LIGHTSEAL_TOOL_SYS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* The three files every program starts with. */
#define SYS_INPUT 0
#define SYS_OUTPUT 1
#define SYS_MESSAGES 2

/* Open the file at path to read it: its number, or a negative error. */
int sys_open(const char *path);

/*
 * Make a new file at path to write it: its number, or a negative error.
 * It fails when there is anything at path already, a symbolic link too:
 * the tool never writes over a file. A secret file is one that only its
 * owner may read and write; another gets what the process's umask
 * leaves.
 */
int sys_create(const char *path, bool secret);

/*
 * Read count bytes, or all there is when the file ends before that: the
 * number of bytes read, which is below count only at the end of the
 * file, or a negative error.
 */
ptrdiff_t sys_read(int file, void *buffer, size_t count);

/* Write all count bytes: 0, or a negative error. */
int sys_write(int file, const void *buffer, size_t count);

/* Close a file: 0, or a negative error, which for a file that was
 * written may be the first news of bytes that did not reach it. */
int sys_close(int file);

/* Remove the file at path, if it can be. */
void sys_remove(const char *path);

/* Whether a file is a terminal. */
bool sys_is_terminal(int file);

/* count bytes of memory, all zero, or nullptr when there is none; count
 * is above 0. */
void *sys_memory(size_t count);

/* Give back what sys_memory gave, with its count. */
void sys_memory_free(void *memory, size_t count);

/* Words for a negative number that a call here returned, as in "no such
 * file or directory". Never nullptr. */
const char *sys_error(int error);

#endif /* LIGHTSEAL_TOOL_SYS_H */
