#ifndef DSAA_H
#define DSAA_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DSAA_KEY_BYTES  16 /* 128-bit key (e.g. K or KS) */
#define DSAA_RAND_BYTES  8 /* 64-bit random value (RS or RAND_F) */
#define DSAA_OUT_BYTES  16 /* 128-bit output (UAK, KS, or RES1||DCK) */

/* Compute DSAA(r, k) -> 16-byte output e (A11/A12/A21) */
void dsaa_calc(const uint8_t k[DSAA_KEY_BYTES],
               const uint8_t r[DSAA_RAND_BYTES],
               uint8_t e[DSAA_OUT_BYTES]);

#ifdef __cplusplus
}
#endif

#endif /* DSAA_H */
