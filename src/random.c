/*
 * random.c: the kernel's random bytes. The one file of the library that
 * makes a system call, through lightc.
 */

#include "random.h"
#include "ct.h"

#include <lightc/random.h>

bool lsl_random_system(void *context, uint8_t *buffer, size_t length) {
    (void)context;
    lc_result result = lc_random_bytes(buffer, length);
    if (lc_is_err(result)) {
        lsl_wipe(buffer, length);
        return false;
    }
    /* What the kernel gave is a secret until its caller publishes it. */
    lsl_ct_secret(buffer, length);
    return true;
}
