#ifndef DSC_CIPHER_H
#define DSC_CIPHER_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DSC_KEY_BYTES                8   /* 64-Bit Cipher Key (CK) */
#define DSC_KEYSTREAM_BYTES          90  /* 720 Bits: 360 Bits FP->PP + 360 Bits PP->FP */
#define DSC_SEG_BYTES                45  /* 360 Bits per direction (D32) */
#define DSC_AFIELD_TAIL_BYTES        5   /* 40 Bits (KSS 0..39) */
#define DSC_BFIELD_BYTES             40  /* 320 Bits unprotected B-field (KSS 40..359) */
#define DSC_BFIELD_SINGLE_DATA_BYTES 38  /* 304 Bit payload + 2 Byte RB0-CRC */
#define DSC_SUBFIELD_COUNT           4   /* B0..B3 */
#define DSC_SUBFIELD_STRIDE_BYTES    10  /* 8 Byte data + 2 Byte RBj-CRC */
#define DSC_SUBFIELD_DATA_BYTES      8   /* 64 Bit data per subfield */

/* Double-Slot (D80) definitions per ETSI EN 300 175-7 Clause 6.4.9 */
#define DSC_D80_KEYSTREAM_BYTES          210 /* 1680 Bits: 840 Bits FP->PP + 840 Bits PP->FP */
#define DSC_D80_SEG_BYTES                105 /* 840 Bits per direction */
#define DSC_D80_BFIELD_BYTES             100 /* 800 Bits unprotected B-field */
#define DSC_D80_BFIELD_SINGLE_DATA_BYTES 96  /* 768 Bit payload + 4 Byte RB0-CRC */
#define DSC_D80_SUBFIELD_COUNT           10  /* B0..B9 */

typedef enum {
    DSC_DIR_FP_TO_PP = 0, /* Downlink (Slots 0..11)  -> cs0..cs359   */
    DSC_DIR_PP_TO_FP = 1  /* Uplink   (Slots 12..23) -> cs360..cs719 */
} dsc_direction_t;

typedef struct {
    uint8_t  ck[DSC_KEY_BYTES];
    bool     has_key;
    bool     cipher_active;
    uint32_t multiframe_num; /* 24-Bit Multiframe number from Q-channel */
} dsc_context_t;

/* Initialize DSC context */
void dsc_init(dsc_context_t *ctx);

/* Convert a 64-bit DCK (from DSAA/DSAA2) to CK (reversed byte order per ETSI EN 300 175-7 Table L.10) */
void dsc_dck_to_ck(const uint8_t dck[DSC_KEY_BYTES], uint8_t ck[DSC_KEY_BYTES]);

/* Set the 64-bit Cipher Key (CK) directly */
void dsc_set_key(dsc_context_t *ctx, const uint8_t ck[DSC_KEY_BYTES]);

/* Build 35-bit IV for Basic Connections (frame 0..15, multiframe 24-bit) */
uint64_t dsc_build_iv_basic(uint8_t frame_num, uint32_t multiframe_num);

/* Build 35-bit IV for Advanced Connections (incl. 4-bit LBN) */
uint64_t dsc_build_iv_advanced(uint8_t frame_num, uint32_t multiframe_num, uint8_t lbn);

/* Generate variable-length DSC keystream (e.g. 90 bytes for D32, 210 bytes for D80) */
void dsc_keystream_len(const uint8_t ck[DSC_KEY_BYTES],
                       uint64_t iv,
                       uint8_t *output,
                       size_t len_bytes);

/* Generate 720-bit (90-byte) DSC keystream for one full-slot (D32) frame */
void dsc_keystream(const uint8_t ck[DSC_KEY_BYTES],
                   uint64_t iv,
                   uint8_t output[DSC_KEYSTREAM_BYTES]);

/* Generate 1680-bit (210-byte) DSC keystream for one double-slot (D80) frame */
void dsc_keystream_d80(const uint8_t ck[DSC_KEY_BYTES],
                       uint64_t iv,
                       uint8_t output[DSC_D80_KEYSTREAM_BYTES]);

/* Decrypt 40-byte (320-bit) B-field in unprotected format */
void dsc_decrypt_bfield_unprotected(const uint8_t keystream[DSC_KEYSTREAM_BYTES],
                                    dsc_direction_t dir,
                                    const uint8_t cipher_b[DSC_BFIELD_BYTES],
                                    uint8_t plain_b[DSC_BFIELD_BYTES]);

/* Decrypt 40-byte B-field in singlesubfield protected format (leaves RB0 unchanged) */
void dsc_decrypt_bfield_protected_single(const uint8_t keystream[DSC_KEYSTREAM_BYTES],
                                         dsc_direction_t dir,
                                         const uint8_t cipher_b[DSC_BFIELD_BYTES],
                                         uint8_t plain_b[DSC_BFIELD_BYTES]);

/* Decrypt 40-byte B-field in multisubfield / E-type / E+U format (leaves RB0..RB3 unchanged) */
void dsc_decrypt_bfield_protected_multi(const uint8_t keystream[DSC_KEYSTREAM_BYTES],
                                        dsc_direction_t dir,
                                        const uint8_t cipher_b[DSC_BFIELD_BYTES],
                                        uint8_t plain_b[DSC_BFIELD_BYTES]);

/* Decrypt 100-byte (800-bit) D80 B-field formats */
void dsc_decrypt_d80_bfield_unprotected(const uint8_t keystream[DSC_D80_KEYSTREAM_BYTES],
                                        dsc_direction_t dir,
                                        const uint8_t cipher_b[DSC_D80_BFIELD_BYTES],
                                        uint8_t plain_b[DSC_D80_BFIELD_BYTES]);

void dsc_decrypt_d80_bfield_protected_single(const uint8_t keystream[DSC_D80_KEYSTREAM_BYTES],
                                             dsc_direction_t dir,
                                             const uint8_t cipher_b[DSC_D80_BFIELD_BYTES],
                                             uint8_t plain_b[DSC_D80_BFIELD_BYTES]);

void dsc_decrypt_d80_bfield_protected_multi(const uint8_t keystream[DSC_D80_KEYSTREAM_BYTES],
                                            dsc_direction_t dir,
                                            const uint8_t cipher_b[DSC_D80_BFIELD_BYTES],
                                            uint8_t plain_b[DSC_D80_BFIELD_BYTES]);

/* Decrypt 40-bit A-field tail data (only when T is type CT / C-channel) */
void dsc_decrypt_afield_ct(const uint8_t *keystream,
                           size_t seg_bytes,
                           dsc_direction_t dir,
                           const uint8_t cipher_t[DSC_AFIELD_TAIL_BYTES],
                           uint8_t plain_t[DSC_AFIELD_TAIL_BYTES]);

#ifdef __cplusplus
}
#endif

#endif /* DSC_CIPHER_H */
