#include "dsc_collector.h"
#include <string.h>

/* Standard DECT scrambling table (first 31 bytes per frame_num % 8) */
static const uint8_t k_scrt[8][31] = {
    {0x3B,0xCD,0x21,0x5D,0x88,0x65,0xBD,0x44,0xEF,0x34,0x85,0x76,0x21,0x96,0xF5,
     0x13,0xBC,0xD2,0x15,0xD8,0x86,0x5B,0xD4,0x4E,0xF3,0x48,0x57,0x62,0x19,0x6F,0x51},
    {0x32,0xDE,0xA2,0x77,0x9A,0x42,0xBB,0x10,0xCB,0x7A,0x89,0xDE,0x69,0x0A,0xEC,
     0x43,0x2D,0xEA,0x27,0x79,0xA4,0x2B,0xB1,0x0C,0xB7,0xA8,0x9D,0xE6,0x90,0xAE,0xC4},
    {0x2D,0xEA,0x27,0x79,0xA4,0x2B,0xB1,0x0C,0xB7,0xA8,0x9D,0xE6,0x90,0xAE,0xC4,
     0x32,0xDE,0xA2,0x77,0x9A,0x42,0xBB,0x10,0xCB,0x7A,0x89,0xDE,0x69,0x0A,0xEC,0x43},
    {0x27,0x79,0xA4,0x2B,0xB1,0x0C,0xB7,0xA8,0x9D,0xE6,0x90,0xAE,0xC4,0x32,0xDE,
     0xA2,0x77,0x9A,0x42,0xBB,0x10,0xCB,0x7A,0x89,0xDE,0x69,0x0A,0xEC,0x43,0x2D,0xEA},
    {0x19,0x6F,0x51,0x3B,0xCD,0x21,0x5D,0x88,0x65,0xBD,0x44,0xEF,0x34,0x85,0x76,
     0x21,0x96,0xF5,0x13,0xBC,0xD2,0x15,0xD8,0x86,0x5B,0xD4,0x4E,0xF3,0x48,0x57,0x62},
    {0x13,0xBC,0xD2,0x15,0xD8,0x86,0x5B,0xD4,0x4E,0xF3,0x48,0x57,0x62,0x19,0x6F,
     0x51,0x3B,0xCD,0x21,0x5D,0x88,0x65,0xBD,0x44,0xEF,0x34,0x85,0x76,0x21,0x96,0xF5},
    {0x0C,0xB7,0xA8,0x9D,0xE6,0x90,0xAE,0xC4,0x32,0xDE,0xA2,0x77,0x9A,0x42,0xBB,
     0x10,0xCB,0x7A,0x89,0xDE,0x69,0x0A,0xEC,0x43,0x2D,0xEA,0x27,0x79,0xA4,0x2B,0xB1},
    {0x79,0xA4,0x2B,0xB1,0x0C,0xB7,0xA8,0x9D,0xE6,0x90,0xAE,0xC4,0x32,0xDE,0xA2,
     0x77,0x9A,0x42,0xBB,0x10,0xCB,0x7A,0x89,0xDE,0x69,0x0A,0xEC,0x43,0x2D,0xEA,0x27},
};

bool dsc_collector_open(dsc_collector_t *col,
                        const char *frames_path,
                        const char *ks_path) {
    if (!col) return false;
    memset(col, 0, sizeof(*col));
    if (frames_path) {
        col->frames_fp = fopen(frames_path, "wb");
        if (!col->frames_fp) return false;
    }
    if (ks_path) {
        col->ks_fp = fopen(ks_path, "wb");
        if (!col->ks_fp) {
            dsc_collector_close(col);
            return false;
        }
    }
    return true;
}

void dsc_collector_close(dsc_collector_t *col) {
    if (!col) return;
    if (col->frames_fp) {
        fclose(col->frames_fp);
        col->frames_fp = NULL;
    }
    if (col->ks_fp) {
        fclose(col->ks_fp);
        col->ks_fp = NULL;
    }
}

void dsc_collector_write_frame(dsc_collector_t *col,
                               uint64_t iv,
                               dsc_direction_t dir,
                               uint8_t slot,
                               const uint8_t b_cipher[DSC_BFIELD_BYTES]) {
    if (!col || !col->frames_fp || !b_cipher) return;
    dsc_frame_record_t rec;
    rec.iv   = iv & 0x7FFFFFFFFULL;
    rec.dir  = (uint8_t)dir;
    rec.slot = slot;
    memcpy(rec.b_cipher, b_cipher, DSC_BFIELD_BYTES);
    fwrite(&rec, sizeof(rec), 1, col->frames_fp);
    col->frame_count++;
}

void dsc_collector_write_ks(dsc_collector_t *col,
                            uint64_t iv,
                            dsc_direction_t dir,
                            dsc_sample_type_t type,
                            const uint8_t *ks_bytes,
                            size_t ks_len) {
    if (!col || !col->ks_fp || !ks_bytes) return;
    dsc_ks_sample_t smp;
    memset(&smp, 0, sizeof(smp));
    smp.iv   = iv & 0x7FFFFFFFFULL;
    smp.dir  = (uint8_t)dir;
    smp.type = (uint8_t)type;
    if (ks_len > DSC_BFIELD_BYTES) ks_len = DSC_BFIELD_BYTES;
    memcpy(smp.keystream, ks_bytes, ks_len);
    fwrite(&smp, sizeof(smp), 1, col->ks_fp);
    col->ks_count++;
    if (type == DSC_SAMPLE_C_CHANNEL) col->c_sample_count++;
    else                              col->b_sample_count++;
}

bool dsc_collector_add_c_channel(dsc_collector_t *col,
                                 uint64_t iv,
                                 dsc_direction_t dir,
                                 const uint8_t cipher_t[DSC_AFIELD_TAIL_BYTES],
                                 const uint8_t known_plain_t[DSC_AFIELD_TAIL_BYTES]) {
    if (!col || !col->ks_fp || !cipher_t || !known_plain_t) return false;
    uint8_t ks[DSC_AFIELD_TAIL_BYTES];
    for (size_t i = 0; i < DSC_AFIELD_TAIL_BYTES; i++) {
        ks[i] = (uint8_t)(cipher_t[i] ^ known_plain_t[i]);
    }
    dsc_collector_write_ks(col, iv, dir, DSC_SAMPLE_C_CHANNEL, ks, DSC_AFIELD_TAIL_BYTES);
    return true;
}

bool dsc_collector_try_b_silence(dsc_collector_t *col,
                                 uint64_t iv,
                                 dsc_direction_t dir,
                                 const uint8_t b_cipher[DSC_BFIELD_BYTES]) {
    if (!col || !col->ks_fp || !b_cipher) return false;
    uint8_t fn_mod = (uint8_t)(iv & 0x07u);
    uint8_t ks[DSC_BFIELD_BYTES];
    for (int i = 0; i < DSC_BFIELD_BYTES; i++) {
        uint8_t plain_scrambled = (uint8_t)(0xFFu ^ k_scrt[fn_mod][i % 31]);
        ks[i] = (uint8_t)(b_cipher[i] ^ plain_scrambled);
    }
    dsc_collector_write_ks(col, iv, dir, DSC_SAMPLE_B_SILENCE, ks, DSC_BFIELD_BYTES);
    return true;
}

void dsc_cchan_tracker_init(dsc_cchan_tracker_t *trk, bool enabled) {
    if (!trk) return;
    memset(trk, 0, sizeof(*trk));
    trk->enabled = enabled;
}

void dsc_cchan_tracker_observe_clear(dsc_cchan_tracker_t *trk,
                                     const uint8_t *nwk,
                                     uint8_t nwk_len,
                                     uint8_t lapc_ctrl) {
    if (!trk || !nwk || nwk_len < 12) return;
    /* Check PD=0x03 (Call Control) + {CC-INFO} (0x7B) + <<MULTI-DISPLAY>> (0x28) */
    if ((nwk[0] & 0x0Fu) != 0x03u || nwk[1] != 0x7Bu) return;
    for (uint8_t pos = 2; pos + 10 < nwk_len; ) {
        uint8_t ei = nwk[pos];
        if ((ei & 0x80u) != 0) { pos += 1; continue; }
        uint8_t ie_len = nwk[pos + 1];
        if (pos + 2 + ie_len > nwk_len) break;
        if (ei == 0x28u && ie_len >= 9) {
            const uint8_t *d = &nwk[pos + 2];
            uint8_t off = (d[0] < 0x20u && ie_len >= 10) ? 1u : 0u;
            if (off + 8 <= ie_len &&
                d[off + 0] >= '0' && d[off + 0] <= '2' &&
                d[off + 1] >= '0' && d[off + 1] <= '9' &&
                d[off + 2] == ':' &&
                d[off + 3] >= '0' && d[off + 3] <= '5' &&
                d[off + 4] >= '0' && d[off + 4] <= '9' &&
                d[off + 5] == ':' &&
                d[off + 6] >= '0' && d[off + 6] <= '5' &&
                d[off + 7] >= '0' && d[off + 7] <= '9') {
                uint32_t hh = (uint32_t)((d[off + 0] - '0') * 10 + (d[off + 1] - '0'));
                uint32_t mm = (uint32_t)((d[off + 3] - '0') * 10 + (d[off + 4] - '0'));
                uint32_t ss = (uint32_t)((d[off + 6] - '0') * 10 + (d[off + 7] - '0'));
                trk->elapsed_sec       = hh * 3600u + mm * 60u + ss;
                trk->lapc_ns           = (uint8_t)(lapc_ctrl & 0x0Eu);
                trk->seen_clear_hhmmss = true;
                trk->confirmed_1hz     = true;
                return;
            }
        }
        pos += (uint8_t)(2 + ie_len);
    }
}

size_t dsc_cchan_tracker_feed_encrypted(dsc_cchan_tracker_t *trk,
                                        dsc_collector_t *col,
                                        uint64_t abs_frame,
                                        uint64_t iv,
                                        dsc_direction_t dir,
                                        uint8_t ta,
                                        const uint8_t cipher_t[DSC_AFIELD_TAIL_BYTES]) {
    if (!trk || !trk->enabled || !col || !col->ks_fp || !cipher_t) return 0;
    if (dir != DSC_DIR_FP_TO_PP) return 0;
    if (ta != 0u && ta != 1u) return 0;

    /* Reset burst if gap > 4 frames or TA did not alternate */
    if (trk->burst_len > 0) {
        uint64_t diff = (abs_frame >= trk->prev_frame) ? (abs_frame - trk->prev_frame) : 999u;
        if (diff == 0u || diff > 4u || ta == trk->prev_ta) {
            trk->burst_len = 0;
        }
    }

    uint8_t idx = trk->burst_len;
    trk->burst_iv[idx]    = iv & 0x7FFFFFFFFULL;
    trk->burst_frame[idx] = abs_frame;
    memcpy(trk->burst_cipher[idx], cipher_t, DSC_AFIELD_TAIL_BYTES);
    trk->prev_ta    = ta;
    trk->prev_frame = abs_frame;
    trk->burst_len++;

    if (trk->burst_len < 5u) return 0;

    /* Completed a 5-frame Ct burst */
    uint64_t burst_start = trk->burst_frame[0];
    trk->burst_len = 0;

    if (trk->last_burst_frame == 0u) {
        trk->last_burst_frame = burst_start;
        if (!trk->confirmed_1hz) {
            /* Wait for 2nd burst ~100 frames later to confirm 1-Hz cadence */
            return 0;
        }
    } else {
        uint64_t period = (burst_start >= trk->last_burst_frame)
                          ? (burst_start - trk->last_burst_frame)
                          : 0u;
        trk->last_burst_frame = burst_start;
        if (period < 80u || period > 120u) {
            return 0; /* Not a 1-Hz periodic timer update */
        }
        trk->confirmed_1hz = true;
    }

    /* Advance 1 second & LAPC N(S) (+2 mod 16) */
    trk->elapsed_sec++;
    trk->lapc_ns = (uint8_t)((trk->lapc_ns + 2u) & 0x0Eu);

    uint32_t hh = (trk->elapsed_sec / 3600u) % 24u;
    uint32_t mm = (trk->elapsed_sec / 60u)   % 60u;
    uint32_t ss =  trk->elapsed_sec          % 60u;

    /* Known 5-byte Ct segments per "Cryptanalysis of the DECT Standard Cipher" */
    uint8_t plain[4][DSC_AFIELD_TAIL_BYTES] = {
        { 0x13u, trk->lapc_ns, 0x41u, 0x83u, 0x7Bu },
        { 0x28u, 0x0Cu, 0x02u, (uint8_t)('0' + hh / 10u), (uint8_t)('0' + hh % 10u) },
        { 0x3Au, (uint8_t)('0' + mm / 10u), (uint8_t)('0' + mm % 10u), 0x3Au, (uint8_t)('0' + ss / 10u) },
        { (uint8_t)('0' + ss % 10u), 0x1Au, 0x0Au, 0x0Du, 0xF0u }
    };

    size_t added = 0;
    for (int k = 0; k < 4; k++) {
        if (dsc_collector_add_c_channel(col, trk->burst_iv[k], dir, trk->burst_cipher[k], plain[k])) {
            added++;
        }
    }
    return added;
}
