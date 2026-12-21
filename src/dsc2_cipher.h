#ifndef DSC2_CIPHER_H
#define DSC2_CIPHER_H

#include "dsc_cipher.h"
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DSC2_KEY_BYTES      16
#define DSC2_IV_BYTES       8
#define DSC2_MAX_KS_BYTES   605

void dsc2_extend_key_64(const uint8_t ck64[DSC_KEY_BYTES], uint8_t ck128[DSC2_KEY_BYTES]);
uint64_t dsc2_build_iv_basic(uint8_t frame_num, uint32_t multiframe_num);
uint64_t dsc2_build_iv_advanced(uint8_t frame_num, uint32_t multiframe_num, uint8_t lbn);
void dsc2_keystream(const uint8_t ck[DSC2_KEY_BYTES],
                    uint64_t iv64,
                    uint8_t *output,
                    size_t len_bytes);
void dsc2_keystream_d32(const uint8_t ck[DSC2_KEY_BYTES],
                        uint8_t frame_num,
                        uint32_t multiframe_num,
                        uint8_t output[DSC_KEYSTREAM_BYTES]);
void dsc2_keystream_d80(const uint8_t ck[DSC2_KEY_BYTES],
                        uint8_t frame_num,
                        uint32_t multiframe_num,
                        uint8_t output[DSC_D80_KEYSTREAM_BYTES]);

#ifdef __cplusplus
}
#endif

#endif /* DSC2_CIPHER_H */
