#include "dect_audit.h"
#include <string.h>

void dect_audit_init(dect_audit_part_t *st) {
    if (!st) return;
    memset(st, 0, sizeof(*st));
}

int dect_audit_security_level(const dect_audit_part_t *st) {
    if (!st) return 0;
    if (!st->saw_pt_auth) return 0;
    if (!st->saw_voice_enc) return 1;
    if (!st->saw_sig_enc || st->saw_unenc_cc) return 2;
    return 3;
}

bool dect_audit_check_iv(dect_audit_part_t *st,
                         uint64_t iv,
                         uint8_t dir,
                         FILE *log_fp,
                         int rx_id) {
    if (!st) return false;
    uint64_t iv35 = iv & 0x7FFFFFFFFULL;

    bool reused = false;
    size_t n = (st->iv_hist_count < DECT_AUDIT_IV_HIST) ? st->iv_hist_count : DECT_AUDIT_IV_HIST;
    for (size_t i = 0; i < n; i++) {
        if (st->iv_hist[i] == iv35 && st->dir_hist[i] == dir) {
            reused = true;
            break;
        }
    }

    st->iv_hist[st->iv_hist_pos]  = iv35;
    st->dir_hist[st->iv_hist_pos] = dir;
    st->iv_hist_pos = (st->iv_hist_pos + 1u) % DECT_AUDIT_IV_HIST;
    if (st->iv_hist_count < DECT_AUDIT_IV_HIST) st->iv_hist_count++;

    if (reused) {
        st->iv_reuse_count++;
        if (log_fp) {
            fprintf(log_fp, "[AUDIT rx%d] IV-REUSE detected! IV=0x%09llX dir=%u (total=%u)\n",
                    rx_id, (unsigned long long)iv35, (unsigned)dir, st->iv_reuse_count);
            fflush(log_fp);
        }
    }
    return reused;
}

bool dect_audit_on_cipher_enabled(dect_audit_part_t *st,
                                  FILE *log_fp,
                                  int rx_id) {
    if (!st) return false;
    st->saw_voice_enc = true;
    if (st->saw_unenc_cc && !st->late_encryption_warned) {
        st->late_encryption_warned = true;
        if (log_fp) {
            fprintf(log_fp, "[AUDIT rx%d] LATE-ENCRYPTION: Cleartext CC signalling (%s) observed before ciphering started!\n",
                    rx_id,
                    st->last_dialed_digits[0] ? st->last_dialed_digits : "CC-SETUP/CC-INFO");
            fflush(log_fp);
        }
        return true;
    }
    return false;
}

void dect_audit_inspect_cc_nwk(dect_audit_part_t *st,
                               const uint8_t *nwk,
                               uint8_t nwk_len,
                               bool is_ciphered,
                               FILE *log_fp,
                               int rx_id) {
    if (!st || !nwk || nwk_len < 2) return;
    if ((nwk[0] & 0x0Fu) != 0x03u) return; /* PD != Call Control (0x03) */

    if (is_ciphered) {
        st->saw_sig_enc = true;
        return;
    }

    uint8_t msg_type = nwk[1];
    if (msg_type != 0x05u && msg_type != 0x7Bu) {
        /* Only track {CC-SETUP} (0x05) and {CC-INFO} (0x7B) */
        return;
    }

    st->saw_unenc_cc = true;
    if (log_fp) {
        fprintf(log_fp, "[AUDIT rx%d] CLEARTEXT %s (PD=0x03, len=%u)\n",
                rx_id, (msg_type == 0x05u) ? "{CC-SETUP}" : "{CC-INFO}", (unsigned)nwk_len);
    }

    /* Scan variable-length IEs for <<MULTI-KEYPAD>> (0x2C) */
    for (uint8_t pos = 2; pos + 2 <= nwk_len; ) {
        uint8_t ei = nwk[pos];
        if ((ei & 0x80u) != 0u) {
            pos += 1u;
            continue;
        }
        uint8_t ie_len = nwk[pos + 1u];
        if ((uint16_t)pos + 2u + ie_len > nwk_len) break;

        if (ei == 0x2Cu && ie_len > 0u) {
            char digits[32];
            size_t dlen = 0;
            for (uint8_t i = 0; i < ie_len && dlen + 1u < sizeof(digits); i++) {
                uint8_t ch = nwk[pos + 2u + i];
                if (ch >= 0x20u && ch <= 0x7Eu) {
                    digits[dlen++] = (char)ch;
                }
            }
            digits[dlen] = '\0';
            if (dlen > 0) {
                size_t cur_len = strlen(st->last_dialed_digits);
                if (cur_len + dlen < sizeof(st->last_dialed_digits)) {
                    strcat(st->last_dialed_digits, digits);
                }
                if (log_fp) {
                    fprintf(log_fp, "[AUDIT rx%d] CLEARTEXT KEYPAD DIGITS: \"%s\" (buffer=\"%s\")\n",
                            rx_id, digits, st->last_dialed_digits);
                }
            }
        }
        pos = (uint8_t)(pos + 2u + ie_len);
    }

    if (log_fp) fflush(log_fp);
}
