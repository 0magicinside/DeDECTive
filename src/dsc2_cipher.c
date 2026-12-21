#include "dsc2_cipher.h"
#include <string.h>

static uint8_t gf_mul(uint8_t a, uint8_t b) {
    uint8_t p = 0;
    for (int i = 0; i < 8; i++) {
        if (b & 1u) p ^= a;
        uint8_t hi = a & 0x80u;
        a <<= 1;
        if (hi) a ^= 0x1Bu;
        b >>= 1;
    }
    return p;
}

static uint8_t gf_inv(uint8_t x) {
    if (x == 0) return 0;
    uint8_t r = 1, p = x;
    uint8_t e = 254;
    while (e) {
        if (e & 1u) r = gf_mul(r, p);
        p = gf_mul(p, p);
        e >>= 1;
    }
    return r;
}

static uint8_t aes_sbox(uint8_t x) {
    uint8_t s = gf_inv(x);
    uint8_t y = s ^ (uint8_t)((s << 1) | (s >> 7)) ^
                    (uint8_t)((s << 2) | (s >> 6)) ^
                    (uint8_t)((s << 3) | (s >> 5)) ^
                    (uint8_t)((s << 4) | (s >> 4)) ^ 0x63u;
    return y;
}

static void aes_key_expansion(const uint8_t key[16], uint8_t rk[176]) {
    static const uint8_t rcon[10] = {
        0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36
    };
    memcpy(rk, key, 16);
    for (int i = 4; i < 44; i++) {
        uint8_t tmp[4];
        memcpy(tmp, &rk[(i - 1) * 4], 4);
        if (i % 4 == 0) {
            uint8_t t = tmp[0];
            tmp[0] = aes_sbox(tmp[1]) ^ rcon[(i / 4) - 1];
            tmp[1] = aes_sbox(tmp[2]);
            tmp[2] = aes_sbox(tmp[3]);
            tmp[3] = aes_sbox(t);
        }
        for (int j = 0; j < 4; j++) {
            rk[i * 4 + j] = rk[(i - 4) * 4 + j] ^ tmp[j];
        }
    }
}

static void aes128_encrypt_block(const uint8_t rk[176], const uint8_t in[16], uint8_t out[16]) {
    uint8_t st[16];
    memcpy(st, in, 16);

    for (int i = 0; i < 16; i++) st[i] ^= rk[i];

    for (int round = 1; round <= 10; round++) {
        for (int i = 0; i < 16; i++) st[i] = aes_sbox(st[i]);

        /* ShiftRows */
        uint8_t t = st[1];
        st[1] = st[5]; st[5] = st[9]; st[9] = st[13]; st[13] = t;
        t = st[2]; st[2] = st[10]; st[10] = t;
        t = st[6]; st[6] = st[14]; st[14] = t;
        t = st[15];
        st[15] = st[11]; st[11] = st[7]; st[7] = st[3]; st[3] = t;

        if (round < 10) {
            for (int c = 0; c < 4; c++) {
                int idx = c * 4;
                uint8_t a0 = st[idx], a1 = st[idx + 1], a2 = st[idx + 2], a3 = st[idx + 3];
                uint8_t xr = a0 ^ a1 ^ a2 ^ a3;
                st[idx]     ^= xr ^ gf_mul(a0 ^ a1, 2);
                st[idx + 1] ^= xr ^ gf_mul(a1 ^ a2, 2);
                st[idx + 2] ^= xr ^ gf_mul(a2 ^ a3, 2);
                st[idx + 3] ^= xr ^ gf_mul(a3 ^ a0, 2);
            }
        }

        const uint8_t *rkp = &rk[round * 16];
        for (int i = 0; i < 16; i++) st[i] ^= rkp[i];
    }

    memcpy(out, st, 16);
}

void dsc2_extend_key_64(const uint8_t ck64[DSC_KEY_BYTES], uint8_t ck128[DSC2_KEY_BYTES]) {
    if (!ck64 || !ck128) return;
    memcpy(ck128, ck64, DSC_KEY_BYTES);
    memset(ck128 + DSC_KEY_BYTES, 0, DSC2_KEY_BYTES - DSC_KEY_BYTES);
}

uint64_t dsc2_build_iv_basic(uint8_t frame_num, uint32_t multiframe_num) {
    return (((uint64_t)(multiframe_num & 0xFFFFFFu)) << 4) |
            ((uint64_t)(frame_num & 0x0Fu));
}

uint64_t dsc2_build_iv_advanced(uint8_t frame_num, uint32_t multiframe_num, uint8_t lbn) {
    uint64_t lbn_star = (uint64_t)((15u - (lbn & 0x0Fu)) & 0x0Fu);
    return (lbn_star << 28) | dsc2_build_iv_basic(frame_num, multiframe_num);
}

void dsc2_keystream(const uint8_t ck[DSC2_KEY_BYTES],
                    uint64_t iv64,
                    uint8_t *output,
                    size_t len_bytes) {
    if (!ck || !output || len_bytes == 0) return;

    uint8_t rk[176];
    aes_key_expansion(ck, rk);

    uint8_t ctr_block[16];
    for (int i = 0; i < 8; i++) {
        ctr_block[i] = (uint8_t)((iv64 >> ((7 - i) * 8)) & 0xFFu);
    }

    size_t offset = 0;
    uint64_t j = 0;
    while (offset < len_bytes) {
        for (int i = 0; i < 8; i++) {
            ctr_block[8 + i] = (uint8_t)((j >> ((7 - i) * 8)) & 0xFFu);
        }
        uint8_t block_out[16];
        aes128_encrypt_block(rk, ctr_block, block_out);

        size_t chunk = len_bytes - offset;
        if (chunk > 16) chunk = 16;
        memcpy(output + offset, block_out, chunk);

        offset += chunk;
        j++;
    }
}

void dsc2_keystream_d32(const uint8_t ck[DSC2_KEY_BYTES],
                        uint8_t frame_num,
                        uint32_t multiframe_num,
                        uint8_t output[DSC_KEYSTREAM_BYTES]) {
    uint64_t iv64 = dsc2_build_iv_basic(frame_num, multiframe_num);
    dsc2_keystream(ck, iv64, output, DSC_KEYSTREAM_BYTES);
}

void dsc2_keystream_d80(const uint8_t ck[DSC2_KEY_BYTES],
                        uint8_t frame_num,
                        uint32_t multiframe_num,
                        uint8_t output[DSC_D80_KEYSTREAM_BYTES]) {
    uint64_t iv64 = dsc2_build_iv_basic(frame_num, multiframe_num);
    dsc2_keystream(ck, iv64, output, DSC_D80_KEYSTREAM_BYTES);
}
