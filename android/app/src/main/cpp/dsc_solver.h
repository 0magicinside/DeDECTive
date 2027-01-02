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

/* Compute the JRC-2015 (Coisel & Sanchez Martin) equation verification
 * probability p1 + 0.5625 * p2 + 0.5 * p3 for output bit l (1..8)
 * and register clock triplet (t1, t2, t3). */
double dsc_solver_jrc_eqn_prob(int l, int t1, int t2, int t3, bool is_bfield);

/* Recover 64-bit CK from collected keystream samples.
 * Runs default-key pre-check first, then JRC-2015 sub-range/joint-table
 * clock-guessing (33 equations -> <= 2^31 keys, sequential top-k list)
 * with NTW/Key-Ranking fallback + 64-bit bit-sliced nullspace search.
 * Returns true if a key matching the verification samples was found. */
bool dsc_solver_recover_key(const dsc_ks_sample_t *samples,
                            size_t sample_count,
                            uint8_t ck_out[DSC_KEY_BYTES]);

/* Load keystream samples from a binary file written by dsc_collector. */
size_t dsc_solver_load_samples(const char *ks_path,
                               dsc_ks_sample_t **out_samples);

/* Benchmark the 64-bit bit-sliced DSC key-testing throughput (keys/sec)
 * over at least num_keys candidate keys (rounded up to multiples of 64). */
bool dsc_solver_benchmark(uint64_t num_keys,
                          double *elapsed_sec_out,
                          double *keys_per_sec_out);

/* Thread-safe cooperative cancellation for long-running OpenMP DSC/DSAA sweeps. */
void dsc_solver_request_cancel(void);
void dsc_solver_reset_cancel(void);
bool dsc_solver_is_cancelled(void);

#ifdef __cplusplus
}
#endif

#endif /* DSC_SOLVER_H */
