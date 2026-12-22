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
} dsc_collector_t;

bool dsc_collector_open(dsc_collector_t *col,
                        const char *frames_path,
                        const char *ks_path);
bool dsc_collector_open_append(dsc_collector_t *col,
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

/* Heuristic: detect G.721 silence (0xFF after scrambling) in encrypted B-field */
bool dsc_collector_try_b_silence(dsc_collector_t *col,
                                 uint64_t iv,
                                 dsc_direction_t dir,
                                 const uint8_t b_cipher[DSC_BFIELD_BYTES]);

#ifdef __cplusplus
}
#endif

#endif /* DSC_COLLECTOR_H */
