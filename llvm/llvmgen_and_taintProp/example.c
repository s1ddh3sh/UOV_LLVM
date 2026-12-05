// SPDX-License-Identifier: CC0 OR Apache-2.0

/**
 * An example driver to exercise the UOV NIST API (keygen / sign / open).
 *
 * This is the entry point ("main") that the LLVM taint analysis walks from.
 * The parameter set and variant are selected at compile time through the
 * -D_OV* / -D_OV_CLASSIC macros passed by llvmgen, so unlike MAYO there is no
 * runtime params_t object to thread through the calls.
 */

#include "api.h"

#include <stdlib.h>
#include <string.h>

/**
 * Example for a UOV variant:
 *  - crypto_sign_keypair
 *  - crypto_sign
 *  - crypto_sign_open
 *
 * @return int return code (0 on success, -1 otherwise)
 */
static int example_uov(void) {

    unsigned long long smlen = 0;
    unsigned long long mlen2 = 0;
    size_t msglen = 32;

    unsigned char *pk = calloc(CRYPTO_PUBLICKEYBYTES, 1);
    unsigned char *sk = calloc(CRYPTO_SECRETKEYBYTES, 1);

    unsigned char *sm = calloc(CRYPTO_BYTES + msglen, 1);
    unsigned char *m2 = calloc(CRYPTO_BYTES + msglen, 1);

    unsigned char m[32]  = { 0xe };

    int res = crypto_sign_keypair(pk, sk);
    if (res != 0) {
        res = -1;
        goto err;
    }

    res = crypto_sign(sm, &smlen, m, msglen, sk);
    if (res != 0) {
        res = -1;
        goto err;
    }

    res = crypto_sign_open(m2, &mlen2, sm, smlen, pk);
    if (res != 0 || memcmp(m, m2, msglen)) {
        res = -1;
        goto err;
    } else {
        res = 0;
    }

err:
    free(pk);
    free(sk);
    free(sm);
    free(m2);
    return res;
}

int main(void) {
    return example_uov();
}
