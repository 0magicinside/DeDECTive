#ifndef DSC_COLLECTOR_H
#define DSC_COLLECTOR_H

#include "dsc_cipher.h"
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    DSC_SAMPLE_C_CHANNEL = 0, /* 5-Byte A-field tail (cs0..39) */
    DSC_SAMPLE_B_SILENCE = 1  /* 40-Byte B-field (0xFF silence, cs40..359) */
} dsc_sample_type_t;

#pragma pack(push, 1)
typedef struct {
    uint64_t iv;                              /* 35-bit IV */
    uint8_t  dir;                             /* dsc_direction_t */
    uint8_t  type;                            /* dsc_sample_type_t */
    uint8_t  keystream[DSC_BFIELD_BYTES];     /* 5 bytes used for C-channel, 40 for B-silence */
} dsc_ks_sample_t;

typedef struct {
    uint64_t iv;                              /* 35-bit IV */
    uint8_t  dir;                             /* dsc_direction_t */
    uint8_t  slot;                            /* DECT slot 0..23 */
    uint8_t  b_cipher[DSC_BFIELD_BYTES];      /* Raw encrypted 40-byte B-field */
} dsc_frame_record_t;
#pragma pack(pop)

typedef struct {
    FILE  *frames_fp;
    FILE  *ks_fp;
    size_t frame_count;
    size_t ks_count;
    size_t c_sample_count;
    size_t b_sample_count;
} dsc_collector_t;

/* Tracker for 1-Hz 5-frame C-channel hh:mm:ss display bursts (FP -> PP) */
typedef struct {
    bool     enabled;
    bool     confirmed_1hz;
    bool     seen_clear_hhmmss;
    uint8_t  lapc_ns;          /* LAPC N(S) control octet (0x00, 0x02, ..., 0x0E) */
    uint32_t elapsed_sec;      /* Current hh:mm:ss value in seconds */
    uint64_t last_burst_frame; /* Absolute frame of previous 5-frame Ct burst */
    uint8_t  burst_len;
    uint8_t  prev_ta;
    uint64_t prev_frame;
    uint64_t burst_iv[5];
    uint64_t burst_frame[5];
    uint8_t  burst_cipher[5][DSC_AFIELD_TAIL_BYTES];
} dsc_cchan_tracker_t;

bool dsc_collector_open(dsc_collector_t *col,
                        const char *frames_path,
                        const char *ks_path);
void dsc_collector_close(dsc_collector_t *col);

void dsc_collector_write_frame(dsc_collector_t *col,
                               uint64_t iv,
                               dsc_direction_t dir,
                               uint8_t slot,
                               const uint8_t b_cipher[DSC_BFIELD_BYTES]);

void dsc_collector_write_ks(dsc_collector_t *col,
                            uint64_t iv,
                            dsc_direction_t dir,
                            dsc_sample_type_t type,
                            const uint8_t *ks_bytes,
                            size_t ks_len);

/* Extract 40-bit C-channel keystream (cs0..39) from known 5-byte Ct plaintext */
bool dsc_collector_add_c_channel(dsc_collector_t *col,
                                 uint64_t iv,
                                 dsc_direction_t dir,
                                 const uint8_t cipher_t[DSC_AFIELD_TAIL_BYTES],
                                 const uint8_t known_plain_t[DSC_AFIELD_TAIL_BYTES]);

/* Heuristic: detect G.721 silence (0xFF after scrambling) in encrypted B-field */
bool dsc_collector_try_b_silence(dsc_collector_t *col,
                                 uint64_t iv,
                                 dsc_direction_t dir,
                                 const uint8_t b_cipher[DSC_BFIELD_BYTES]);

/* Initialize C-channel hh:mm:ss pattern tracker */
void dsc_cchan_tracker_init(dsc_cchan_tracker_t *trk, bool enabled);

/* Observe unencrypted C-channel LAPC/CC-INFO display updates to learn N(S) & time */
void dsc_cchan_tracker_observe_clear(dsc_cchan_tracker_t *trk,
                                     const uint8_t *nwk,
                                     uint8_t nwk_len,
                                     uint8_t lapc_ctrl);

/* Feed an encrypted Ct segment (TA=0/1); extracts 4 C-channel samples per confirmed 1-Hz 5-frame burst.
 * Returns number of C-channel keystream samples written (0 or 4). */
size_t dsc_cchan_tracker_feed_encrypted(dsc_cchan_tracker_t *trk,
                                        dsc_collector_t *col,
                                        uint64_t abs_frame,
                                        uint64_t iv,
                                        dsc_direction_t dir,
                                        uint8_t ta,
                                        const uint8_t cipher_t[DSC_AFIELD_TAIL_BYTES]);

#ifdef __cplusplus
}
#endif

#endif /* DSC_COLLECTOR_H */
