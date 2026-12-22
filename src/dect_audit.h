#ifndef DECT_AUDIT_H
#define DECT_AUDIT_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DECT_AUDIT_IV_HIST 64

typedef struct {
    bool     saw_pt_auth;
    bool     saw_voice_enc;
    bool     saw_sig_enc;
    bool     saw_unenc_cc;
    bool     late_encryption_warned;
    uint32_t iv_reuse_count;
    char     last_dialed_digits[64];

    /* Ring buffer of recent (iv, dir) pairs to detect IV reuse */
    uint64_t iv_hist[DECT_AUDIT_IV_HIST];
    uint8_t  dir_hist[DECT_AUDIT_IV_HIST];
    size_t   iv_hist_count;
    size_t   iv_hist_pos;
} dect_audit_part_t;

/* Reset audit state for a part */
void dect_audit_init(dect_audit_part_t *st);

/* Compute Security Level 0..3 per residential DECT security classification */
int dect_audit_security_level(const dect_audit_part_t *st);

/* Record an encryption IV observation; returns true if an IV reuse was detected */
bool dect_audit_check_iv(dect_audit_part_t *st,
                         uint64_t iv,
                         uint8_t dir,
                         FILE *log_fp,
                         int rx_id);

/* Notify audit when ciphering becomes active; returns true if Late Encryption occurred */
bool dect_audit_on_cipher_enabled(dect_audit_part_t *st,
                                  FILE *log_fp,
                                  int rx_id);

/* Parse unencrypted Call Control (PD=0x03) NWK payload for {CC-SETUP}/{CC-INFO} and <<MULTI-KEYPAD>> (0x2C) */
void dect_audit_inspect_cc_nwk(dect_audit_part_t *st,
                               const uint8_t *nwk,
                               uint8_t nwk_len,
                               bool is_ciphered,
                               FILE *log_fp,
                               int rx_id);

#ifdef __cplusplus
}
#endif

#endif /* DECT_AUDIT_H */
