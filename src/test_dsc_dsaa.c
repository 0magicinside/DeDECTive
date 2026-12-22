#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "dsaa.h"
#include "dsaa_attack.h"
#include "dsc_cipher.h"
#include "dsc2_cipher.h"
#include "dsc_solver.h"
#include "g722_decoder.h"
#include "dect_audit.h"
#include "dect_pcap.h"

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        return 1; \
    } \
} while (0)

int main(void) {
    /* 1. DSAA Test Vector */
    uint8_t k_test[16]  = {0x9D,0xDB,0xD2,0x8E,0xFF,0x80,0xF8,0x45,0x27,0x85,0xC6,0xAA,0x87,0x8C,0xB2,0x2F};
    uint8_t rs_test[8]  = {0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07};
    uint8_t res_exp[16] = {0x8A,0x84,0xD8,0xBE,0x95,0x8D,0x32,0x5F,0x3F,0xC7,0xA7,0x68,0x18,0xBD,0xB0,0x86};

    uint8_t res[16], dck[8];
    dsaa_calc(k_test, rs_test, res);
    CHECK(memcmp(res, res_exp, 16) == 0);
    memcpy(dck, res + 4, 8);
    printf("[PASS] DSAA test vector\n");

    /* 2. DCK -> CK + DSC D32 unprotected + protected_single/multi roundtrip */
    uint8_t ck[DSC_KEY_BYTES];
    dsc_dck_to_ck(dck, ck);
    uint64_t iv = dsc_build_iv_basic(5, 0x123456u);
    uint8_t ks[DSC_KEYSTREAM_BYTES];
    dsc_keystream(ck, iv, ks);

    uint8_t plain[DSC_BFIELD_BYTES], cipher[DSC_BFIELD_BYTES], dec[DSC_BFIELD_BYTES];
    for (int i = 0; i < DSC_BFIELD_BYTES; i++) plain[i] = (uint8_t)(i ^ 0xA5u);

    dsc_decrypt_bfield_unprotected(ks, DSC_DIR_FP_TO_PP, plain, cipher);
    dsc_decrypt_bfield_unprotected(ks, DSC_DIR_FP_TO_PP, cipher, dec);
    CHECK(memcmp(plain, dec, DSC_BFIELD_BYTES) == 0);

    dsc_decrypt_bfield_protected_single(ks, DSC_DIR_PP_TO_FP, plain, cipher);
    CHECK(cipher[38] == plain[38] && cipher[39] == plain[39]);
    dsc_decrypt_bfield_protected_single(ks, DSC_DIR_PP_TO_FP, cipher, dec);
    CHECK(memcmp(plain, dec, DSC_BFIELD_BYTES) == 0);

    dsc_decrypt_bfield_protected_multi(ks, DSC_DIR_FP_TO_PP, plain, cipher);
    CHECK(cipher[8] == plain[8] && cipher[9] == plain[9]);
    dsc_decrypt_bfield_protected_multi(ks, DSC_DIR_FP_TO_PP, cipher, dec);
    CHECK(memcmp(plain, dec, DSC_BFIELD_BYTES) == 0);
    printf("[PASS] DSC D32 unprotected & protected single/multi roundtrip\n");

    /* 3. DSC D80 roundtrip */
    uint8_t ks80[DSC_D80_KEYSTREAM_BYTES];
    dsc_keystream_d80(ck, iv, ks80);
    uint8_t p80[DSC_D80_BFIELD_BYTES], c80[DSC_D80_BFIELD_BYTES], d80[DSC_D80_BFIELD_BYTES];
    for (int i = 0; i < DSC_D80_BFIELD_BYTES; i++) p80[i] = (uint8_t)(i * 3u);
    dsc_decrypt_d80_bfield_protected_single(ks80, DSC_DIR_FP_TO_PP, p80, c80);
    CHECK(c80[96] == p80[96] && c80[99] == p80[99]);
    dsc_decrypt_d80_bfield_protected_single(ks80, DSC_DIR_FP_TO_PP, c80, d80);
    CHECK(memcmp(p80, d80, DSC_D80_BFIELD_BYTES) == 0);
    printf("[PASS] DSC D80 protected_single roundtrip\n");

    /* 4. DSC2 AES-128-CTR keystream (verified against OpenSSL AES-128-ECB) */
    uint8_t ck11[16]  = {0x9D,0x8E,0xDF,0x88,0x4E,0xAA,0x83,0xFB,0xBD,0xBA,0x83,0xFF,0xB5,0x2F,0xE8,0xCF};
    uint8_t exp11[16] = {0xFF,0xCB,0xB5,0x99,0xA4,0xF2,0xE2,0xE6,0x35,0x1C,0xBC,0x33,0xFF,0x29,0xDE,0x7C};
    uint8_t ks11[16];
    dsc2_keystream(ck11, dsc2_build_iv_basic(0, 1), ks11, 16);
    CHECK(memcmp(ks11, exp11, 16) == 0);
    printf("[PASS] DSC2 AES-128-CTR keystream\n");

    /* 5. DSAA Attack 4-digit PIN verification */
    uint8_t rs_pair[8] = {0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88};
    dsaa_auth_capture_t auth = {
        {0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08},
        {0xAA,0xBB,0xCC,0xDD,0xEE,0xFF,0x00,0x11},
        {0,0,0,0}
    };
    uint8_t k_pin[16], uak[16], ks_a[16], res_a[16];
    for (int i = 0; i < 16; i++) k_pin[i] = (uint8_t)"1234"[i % 4];
    dsaa_calc(k_pin, rs_pair, uak);
    for (int i = 0; i < 16; i++) uak[i] ^= 0xAAu;
    dsaa_calc(uak, auth.rs, ks_a);
    dsaa_calc(ks_a, auth.rand_f, res_a);
    memcpy(auth.res1, res_a + 12, 4);

    char found_pin[5] = {0};
    uint8_t found_ck[8] = {0};
    CHECK(dsaa_search_4digit_pin(rs_pair, &auth, found_pin, found_ck));
    CHECK(strcmp(found_pin, "1234") == 0);
    printf("[PASS] DSAA 4-digit PIN recovery (PIN=%s)\n", found_pin);

    /* 6. Default-key pre-check */
    uint8_t zero_ck[DSC_KEY_BYTES] = {0};
    uint8_t zero_ks[DSC_KEYSTREAM_BYTES];
    uint64_t zero_iv = dsc_build_iv_basic(3, 0x000010u);
    dsc_keystream(zero_ck, zero_iv, zero_ks);

    dsc_ks_sample_t z_sample;
    memset(&z_sample, 0, sizeof(z_sample));
    z_sample.iv   = zero_iv;
    z_sample.dir  = DSC_DIR_FP_TO_PP;
    z_sample.type = DSC_SAMPLE_B_SILENCE;
    memcpy(z_sample.keystream, zero_ks + DSC_AFIELD_TAIL_BYTES, DSC_BFIELD_BYTES);

    uint8_t rec_ck[DSC_KEY_BYTES] = {0};
    const char *preset_name = NULL;
    CHECK(dsc_solver_try_default_keys(&z_sample, 1, rec_ck, &preset_name));
    CHECK(memcmp(rec_ck, zero_ck, DSC_KEY_BYTES) == 0);
    printf("[PASS] Default-key pre-check (%s)\n", preset_name ? preset_name : "ok");

    /* 7. vendor_A_PRNG generation & pre-check */
    uint8_t prng_val[8];
    dsaa_vendor_a_prng(0x5Au, 0x3A7Cu, prng_val);
    uint8_t det_xv = 0;
    uint16_t det_cnt = 0;
    CHECK(dsaa_is_vendor_a_prng_output(prng_val, &det_xv, &det_cnt));
    CHECK(det_xv == 0x5Au && (det_cnt & 0x7FFFu) == (0x3A7Cu & 0x7FFFu));
    printf("[PASS] vendor_A_PRNG generation & pattern pre-check\n");

    /* 8. DSC2 D80 keystream */
    uint8_t ks2_80[DSC_D80_KEYSTREAM_BYTES];
    dsc2_keystream_d80(ck11, 2, 0x000015u, ks2_80);
    uint8_t ks2_cmp[DSC_D80_KEYSTREAM_BYTES];
    dsc2_keystream(ck11, dsc2_build_iv_basic(2, 0x000015u), ks2_cmp, DSC_D80_KEYSTREAM_BYTES);
    CHECK(memcmp(ks2_80, ks2_cmp, DSC_D80_KEYSTREAM_BYTES) == 0);
    printf("[PASS] DSC2 D80 keystream\n");

    /* 9. G.722 8-kHz decoder sanity check */
    G722_DEC_CTX *g722 = g722_decoder_new(64000, G722_SAMPLE_RATE_8000);
    CHECK(g722 != NULL);
    uint8_t g722_in[80];
    int16_t g722_pcm[80];
    memset(g722_in, 0xFF, sizeof(g722_in));
    int g722_out = g722_decode(g722, g722_in, 80, g722_pcm);
    CHECK(g722_out == 80);
    g722_decoder_destroy(g722);
    printf("[PASS] G.722 8-kHz wideband decoder (80 bytes -> %d PCM samples)\n", g722_out);

    /* 10. DECT Security Audit (CC cleartext, Late Encryption, IV-Reuse) & PCAP writer */
    dect_audit_part_t aud;
    dect_audit_init(&aud);
    aud.saw_pt_auth = true;
    uint8_t cc_info[] = { 0x03, 0x7B, 0x2C, 0x05, 0x32, 0x35, 0x37, 0x31, 0x33 };
    dect_audit_inspect_cc_nwk(&aud, cc_info, sizeof(cc_info), false, NULL, 0);
    CHECK(strcmp(aud.last_dialed_digits, "25713") == 0);
    CHECK(dect_audit_on_cipher_enabled(&aud, NULL, 0) == true);
    CHECK(dect_audit_security_level(&aud) == 2);
    CHECK(dect_audit_check_iv(&aud, 0x123456ULL, 0, NULL, 0) == false);
    CHECK(dect_audit_check_iv(&aud, 0x123456ULL, 0, NULL, 0) == true);
    CHECK(aud.iv_reuse_count == 1);

    dect_pcap_t pcap_t;
    CHECK(dect_pcap_open(&pcap_t, "test_dect_out.pcap"));
    uint8_t af_t[8] = {0x6E, 0x01, 0x1F, 0xD5, 0x18, 0x28, 0x00, 0x00};
    uint8_t bf_t[40] = {0};
    CHECK(dect_pcap_write_packet(&pcap_t, false, 26, 0, 7, af_t, bf_t, 40, 0));
    dect_pcap_close(&pcap_t);
    remove("test_dect_out.pcap");
    printf("[PASS] DECT Security Audit & Wireshark PCAP writer\n");

    return 0;
}
