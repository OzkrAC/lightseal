/*
 * shim.c: the one function of liblightc.a that lightseal's library
 * calls, on the C library, for ./configure hosted and ./configure
 * ctcheck, which link no liblightc.a (docs/testing.md, Hosted).
 *
 * lc_random_bytes here is getrandom(2) with flags 0 until the buffer is
 * full, as lightc's is, with the same result on failure: an error and
 * nothing to use.
 */

#include <errno.h>
#include <sys/random.h>

#include <lightc/random.h>

lc_result lc_random_bytes(void *buf, size_t len) {
    unsigned char *out = buf;
    size_t done = 0;
    while (done < len) {
        ssize_t got = getrandom(out + done, len - done, 0);
        if (got < 0) {
            if (errno == EINTR) {
                continue;
            }
            return lc_err(errno);
        }
        if (got == 0) {
            return lc_err(LC_ERR_IO);
        }
        done += (size_t)got;
    }
    return lc_ok(0);
}
