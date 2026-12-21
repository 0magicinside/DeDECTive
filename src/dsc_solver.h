#ifndef DSC_SOLVER_H
#define DSC_SOLVER_H

#include "dsc_cipher.h"
#include "dsc_collector.h"
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Verify a single 64-bit CK candidate against collected keystream samples. */
bool dsc_solver_verify_key(const uint8_t ck[DSC_KEY_BYTES],
                           const dsc_ks_sample_t *samples,
                           size_t sample_count);

/* Fast pre-check against common default / factory / test 64-bit CK patterns.
 * Returns true and writes the matching key to ck_out (and optional label to name_out). */
bool dsc_solver_try_default_keys(const dsc_ks_sample_t *samples,
                                 size_t sample_count,
                                 uint8_t ck_out[DSC_KEY_BYTES],
                                 const char **name_out);

/* Recover 64-bit CK from collected keystream samples.
 * Runs default-key pre-check first, then NTW clock-guessing +
 * 64-bit bit-sliced nullspace search (with optional OpenMP).
 * Returns true if a key matching the verification samples was found. */
bool dsc_solver_recover_key(const dsc_ks_sample_t *samples,
                            size_t sample_count,
                            uint8_t ck_out[DSC_KEY_BYTES]);

/* Load keystream samples from a binary file written by dsc_collector. */
size_t dsc_solver_load_samples(const char *ks_path,
                               dsc_ks_sample_t **out_samples);

#ifdef __cplusplus
}
#endif

#endif /* DSC_SOLVER_H */
