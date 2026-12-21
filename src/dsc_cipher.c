#include "dsc_cipher.h"
#include <string.h>

/* LFSR lengths and feedback polynomials (Galois configuration) */
#define R1_LEN 17
#define R2_LEN 19
#define R3_LEN 21
#define R4_LEN 23

#define R1_MASK 0x010020u /* Taps: 5, 16 */
#define R2_MASK 0x04100Cu /* Taps: 2, 3, 12, 18 */
#define R3_MASK 0x100002u /* Taps: 1, 20 */
#define R4_MASK 0x400100u /* Taps: 8, 22 */

/* Clock control bit positions */
#define R1_CLKBIT    8
#define R2_CLKBIT    9
#define R3_CLKBIT    10
#define R1_R4_CLKBIT 0
#define R2_R4_CLKBIT 1
#define R3_R4_CLKBIT 2

#define TESTBIT(R, n) (((R) & (1u << (n))) != 0u)

static inline uint32_t dsc_clock(uint32_t lfsr, uint32_t mask) {
    return (lfsr >> 1) ^ ((uint32_t)(-(int32_t)(lfsr & 1u)) & mask);
}

static inline uint32_t dsc_combine(uint32_t c, uint32_t r1, uint32_t r2, uint32_t r3) {
    uint32_t x10 = r1 & 1u;
    uint32_t x11 = (r1 >> 1) & 1u;
    uint32_t x20 = r2 & 1u;
    uint32_t x21 = (r2 >> 1) & 1u;
    uint32_t x30 = r3 & 1u;
    uint32_t x31 = (r3 >> 1) & 1u;

    return ((x11 & x10 & c) ^ (x20 & x11 & x10) ^ (x21 & x10 & c) ^ (x21 & x20 & x10) ^
            (x30 & x10 & c) ^ (x30 & x20 & x10) ^ (x11 & c) ^ (x11 & x10) ^ (x20 & x11) ^
            (x30 & c) ^ (x31 & c) ^ (x31 & x10) ^ x21 ^ x31);
}

void dsc_init(dsc_context_t *ctx) {
    if (!ctx) return;
    memset(ctx, 0, sizeof(*ctx));
}

void dsc_dck_to_ck(const uint8_t dck[DSC_KEY_BYTES], uint8_t ck[DSC_KEY_BYTES]) {
    /* ETSI EN 300 175-7, Table L.10: reverse byte order for classic DSC */
    for (int i = 0; i < DSC_KEY_BYTES; i++) {
        ck[i] = dck[DSC_KEY_BYTES - 1 - i];
    }
}

void dsc_set_key(dsc_context_t *ctx, const uint8_t ck[DSC_KEY_BYTES]) {
    if (!ctx || !ck) return;
    memcpy(ctx->ck, ck, DSC_KEY_BYTES);
    ctx->has_key = true;
}

uint64_t dsc_build_iv_basic(uint8_t frame_num, uint32_t multiframe_num) {
    /* IV[0..3] = frame_num, IV[4..27] = multiframe_num, IV[28..34] = 0 */
    uint64_t iv = ((uint64_t)(frame_num & 0x0Fu)) |
                  (((uint64_t)(multiframe_num & 0xFFFFFFu)) << 4);
    return iv & 0x7FFFFFFFFULL;
}

uint64_t dsc_build_iv_advanced(uint8_t frame_num, uint32_t multiframe_num, uint8_t lbn) {
    /* IV[28..31] = LBN* = 15 - LBN */
    uint64_t lbn_star = (uint64_t)((15u - (lbn & 0x0Fu)) & 0x0Fu);
    uint64_t iv = dsc_build_iv_basic(frame_num, multiframe_num) | (lbn_star << 28);
    return iv & 0x7FFFFFFFFULL;
}

void dsc_keystream_len(const uint8_t ck[DSC_KEY_BYTES],
                       uint64_t iv,
                       uint8_t *output,
                       size_t len_bytes) {
    uint8_t input[16];
    uint32_t R1 = 0, R2 = 0, R3 = 0, R4 = 0, COMB = 0;

    if (!output || len_bytes == 0) return;
    memset(output, 0, len_bytes);

    /* Z(IV) || CK: 35-bit IV zero-extended to 64 bits */
    iv &= 0x7FFFFFFFFULL;
    for (int i = 0; i < 8; i++) {
        input[i]     = (uint8_t)((iv >> (i * 8)) & 0xFFu);
        input[i + 8] = ck[i];
    }

    /* 128 clocks to load Z(IV) || CK */
    for (int i = 0; i < 128; i++) {
        uint32_t keybit = (input[i / 8] >> (i & 7)) & 1u;
        R1 = dsc_clock(R1, R1_MASK) ^ (keybit << (R1_LEN - 1));
        R2 = dsc_clock(R2, R2_MASK) ^ (keybit << (R2_LEN - 1));
        R3 = dsc_clock(R3, R3_MASK) ^ (keybit << (R3_LEN - 1));
        R4 = dsc_clock(R4, R4_MASK) ^ (keybit << (R4_LEN - 1));
    }

    size_t total_bits = 40u + (len_bytes * 8u);
    for (size_t i = 0; i < total_bits; i++) {
        /* All-zero check after 11 pre-ciphering rounds */
        if (i == 11u) {
            if (!R1) R1 ^= (1u << (R1_LEN - 1));
            if (!R2) R2 ^= (1u << (R2_LEN - 1));
            if (!R3) R3 ^= (1u << (R3_LEN - 1));
            if (!R4) R4 ^= (1u << (R4_LEN - 1));
        }

        uint32_t N1 = R1;
        uint32_t N2 = R2;
        uint32_t N3 = R3;

        COMB = dsc_combine(COMB, R1, R2, R3);

        if (TESTBIT(R2, R2_CLKBIT) ^ TESTBIT(R3, R3_CLKBIT) ^ TESTBIT(R4, R1_R4_CLKBIT))
            N1 = dsc_clock(R1, R1_MASK);
        if (TESTBIT(R1, R1_CLKBIT) ^ TESTBIT(R3, R3_CLKBIT) ^ TESTBIT(R4, R2_R4_CLKBIT))
            N2 = dsc_clock(R2, R2_MASK);
        if (TESTBIT(R1, R1_CLKBIT) ^ TESTBIT(R2, R2_CLKBIT) ^ TESTBIT(R4, R3_R4_CLKBIT))
            N3 = dsc_clock(R3, R3_MASK);

        R1 = dsc_clock(dsc_clock(N1, R1_MASK), R1_MASK);
        R2 = dsc_clock(dsc_clock(N2, R2_MASK), R2_MASK);
        R3 = dsc_clock(dsc_clock(N3, R3_MASK), R3_MASK);
        R4 = dsc_clock(dsc_clock(dsc_clock(R4, R4_MASK), R4_MASK), R4_MASK);

        if (i >= 40u) {
            size_t b = i - 40u;
            output[b / 8u] |= (uint8_t)(COMB << (7u - (b & 7u)));
        }
    }
}

void dsc_keystream(const uint8_t ck[DSC_KEY_BYTES],
                   uint64_t iv,
                   uint8_t output[DSC_KEYSTREAM_BYTES]) {
    dsc_keystream_len(ck, iv, output, DSC_KEYSTREAM_BYTES);
}

void dsc_keystream_d80(const uint8_t ck[DSC_KEY_BYTES],
                       uint64_t iv,
                       uint8_t output[DSC_D80_KEYSTREAM_BYTES]) {
    dsc_keystream_len(ck, iv, output, DSC_D80_KEYSTREAM_BYTES);
}

void dsc_decrypt_bfield_unprotected(const uint8_t keystream[DSC_KEYSTREAM_BYTES],
                                    dsc_direction_t dir,
                                    const uint8_t cipher_b[DSC_BFIELD_BYTES],
                                    uint8_t plain_b[DSC_BFIELD_BYTES]) {
    size_t offset = (dir == DSC_DIR_PP_TO_FP ? DSC_SEG_BYTES : 0u) + DSC_AFIELD_TAIL_BYTES;
    for (size_t i = 0; i < DSC_BFIELD_BYTES; i++) {
        plain_b[i] = cipher_b[i] ^ keystream[offset + i];
    }
}

void dsc_decrypt_bfield_protected_single(const uint8_t keystream[DSC_KEYSTREAM_BYTES],
                                         dsc_direction_t dir,
                                         const uint8_t cipher_b[DSC_BFIELD_BYTES],
                                         uint8_t plain_b[DSC_BFIELD_BYTES]) {
    size_t offset = (dir == DSC_DIR_PP_TO_FP ? DSC_SEG_BYTES : 0u) + DSC_AFIELD_TAIL_BYTES;
    for (size_t i = 0; i < DSC_BFIELD_SINGLE_DATA_BYTES; i++) {
        plain_b[i] = cipher_b[i] ^ keystream[offset + i];
    }
    /* Last 2 bytes (RB0-CRC) remain unencrypted */
    plain_b[38] = cipher_b[38];
    plain_b[39] = cipher_b[39];
}

void dsc_decrypt_bfield_protected_multi(const uint8_t keystream[DSC_KEYSTREAM_BYTES],
                                        dsc_direction_t dir,
                                        const uint8_t cipher_b[DSC_BFIELD_BYTES],
                                        uint8_t plain_b[DSC_BFIELD_BYTES]) {
    size_t base = (dir == DSC_DIR_PP_TO_FP ? DSC_SEG_BYTES : 0u) + DSC_AFIELD_TAIL_BYTES;
    for (size_t sf = 0; sf < DSC_SUBFIELD_COUNT; sf++) {
        size_t pos = sf * DSC_SUBFIELD_STRIDE_BYTES;
        for (size_t i = 0; i < DSC_SUBFIELD_DATA_BYTES; i++) {
            plain_b[pos + i] = cipher_b[pos + i] ^ keystream[base + pos + i];
        }
        /* 2 bytes RBj-CRC per subfield remain unencrypted */
        plain_b[pos + 8] = cipher_b[pos + 8];
        plain_b[pos + 9] = cipher_b[pos + 9];
    }
}

void dsc_decrypt_d80_bfield_unprotected(const uint8_t keystream[DSC_D80_KEYSTREAM_BYTES],
                                        dsc_direction_t dir,
                                        const uint8_t cipher_b[DSC_D80_BFIELD_BYTES],
                                        uint8_t plain_b[DSC_D80_BFIELD_BYTES]) {
    size_t offset = (dir == DSC_DIR_PP_TO_FP ? DSC_D80_SEG_BYTES : 0u) + DSC_AFIELD_TAIL_BYTES;
    for (size_t i = 0; i < DSC_D80_BFIELD_BYTES; i++) {
        plain_b[i] = cipher_b[i] ^ keystream[offset + i];
    }
}

void dsc_decrypt_d80_bfield_protected_single(const uint8_t keystream[DSC_D80_KEYSTREAM_BYTES],
                                             dsc_direction_t dir,
                                             const uint8_t cipher_b[DSC_D80_BFIELD_BYTES],
                                             uint8_t plain_b[DSC_D80_BFIELD_BYTES]) {
    size_t offset = (dir == DSC_DIR_PP_TO_FP ? DSC_D80_SEG_BYTES : 0u) + DSC_AFIELD_TAIL_BYTES;
    for (size_t i = 0; i < DSC_D80_BFIELD_SINGLE_DATA_BYTES; i++) {
        plain_b[i] = cipher_b[i] ^ keystream[offset + i];
    }
    /* Last 4 bytes (RB0-CRC for D80) remain unencrypted */
    for (size_t i = DSC_D80_BFIELD_SINGLE_DATA_BYTES; i < DSC_D80_BFIELD_BYTES; i++) {
        plain_b[i] = cipher_b[i];
    }
}

void dsc_decrypt_d80_bfield_protected_multi(const uint8_t keystream[DSC_D80_KEYSTREAM_BYTES],
                                            dsc_direction_t dir,
                                            const uint8_t cipher_b[DSC_D80_BFIELD_BYTES],
                                            uint8_t plain_b[DSC_D80_BFIELD_BYTES]) {
    size_t base = (dir == DSC_DIR_PP_TO_FP ? DSC_D80_SEG_BYTES : 0u) + DSC_AFIELD_TAIL_BYTES;
    for (size_t sf = 0; sf < DSC_D80_SUBFIELD_COUNT; sf++) {
        size_t pos = sf * DSC_SUBFIELD_STRIDE_BYTES;
        for (size_t i = 0; i < DSC_SUBFIELD_DATA_BYTES; i++) {
            plain_b[pos + i] = cipher_b[pos + i] ^ keystream[base + pos + i];
        }
        /* 2 bytes RBj-CRC per subfield remain unencrypted */
        plain_b[pos + 8] = cipher_b[pos + 8];
        plain_b[pos + 9] = cipher_b[pos + 9];
    }
}

void dsc_decrypt_afield_ct(const uint8_t *keystream,
                           size_t seg_bytes,
                           dsc_direction_t dir,
                           const uint8_t cipher_t[DSC_AFIELD_TAIL_BYTES],
                           uint8_t plain_t[DSC_AFIELD_TAIL_BYTES]) {
    size_t offset = (dir == DSC_DIR_PP_TO_FP ? seg_bytes : 0u);
    for (size_t i = 0; i < DSC_AFIELD_TAIL_BYTES; i++) {
        plain_t[i] = cipher_t[i] ^ keystream[offset + i];
    }
}
