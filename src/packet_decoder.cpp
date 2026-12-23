#include "packet_decoder.h"
#ifdef DEDECTIVE_WITH_DSC
#include "dsc_cipher.h"
#include "dsc2_cipher.h"
#endif
#include <cstring>
#include <cstdio>
#include <sstream>
#include <iomanip>

namespace dedective {

// ── Scramble table (with corrections by Jakub Hruska) ───────────────────────
// DECT packet decoder. Implemented originally from protocol behavior and public references.
static const uint8_t scrt[8][31] = {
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

// RCRC-16 table (CCITT HDLC variant used in DECT A-field)
static const uint16_t crc_table[16] = {
    0x0000, 0x0589, 0x0b12, 0x0e9b, 0x1624, 0x13ad, 0x1d36, 0x18bf,
    0x2c48, 0x29c1, 0x275a, 0x22d3, 0x3a6c, 0x3fe5, 0x317e, 0x34f7
};

// ── PartInfo helpers ─────────────────────────────────────────────────────────

std::string PartInfo::part_id_hex() const {
    std::ostringstream ss;
    for (int i = 0; i < 5; ++i)
        ss << std::hex << std::setfill('0') << std::setw(2) << (unsigned)part_id[i];
    return ss.str();
}

// ── PacketDecoder ────────────────────────────────────────────────────────────

PacketDecoder::PacketDecoder(PartCallback on_update, VoiceCallback on_voice)
    : on_update_(std::move(on_update)),
      on_voice_(std::move(on_voice))
{
    for (auto& p : parts_) {
        p = PartState{};
        p.pair_rx_id = -1;
        g72x_init_state(&p.g721_state);
    }
}

PacketDecoder::~PacketDecoder() {
    stop_ks_capture();
    stop_pcap_capture();
    stop_audit_log();
    for (int i = 0; i < MAX_PARTS; ++i) {
        if (parts_[i].g722_state) {
            g722_decoder_destroy(parts_[i].g722_state);
            parts_[i].g722_state = nullptr;
        }
    }
}

void PacketDecoder::set_bfield_format(uint8_t fmt) noexcept {
    bfield_format_ = (fmt <= 2u) ? fmt : 0u;
}

bool PacketDecoder::start_ks_capture(const std::string& prefix, bool append) noexcept {
#ifdef DEDECTIVE_WITH_DSC
    stop_ks_capture();
    if (prefix.empty()) return false;
    std::string frames_p = prefix + "_frames.bin";
    std::string ks_p     = prefix + "_ks.bin";
    bool opened = append
        ? dsc_collector_open_append(&ks_collector_, frames_p.c_str(), ks_p.c_str())
        : dsc_collector_open(&ks_collector_, frames_p.c_str(), ks_p.c_str());
    if (opened) {
        std::string auth_p = prefix + "_auth.txt";
        auth_log_fp_ = std::fopen(auth_p.c_str(), append ? "a" : "w");
        ks_capture_active_ = true;
        return true;
    }
#else
    (void)prefix;
    (void)append;
#endif
    return false;
}

void PacketDecoder::stop_ks_capture() noexcept {
#ifdef DEDECTIVE_WITH_DSC
    if (ks_capture_active_) {
        dsc_collector_close(&ks_collector_);
        if (auth_log_fp_) {
            std::fclose(auth_log_fp_);
            auth_log_fp_ = nullptr;
        }
        ks_capture_active_ = false;
    }
#endif
}

bool PacketDecoder::start_pcap_capture(const std::string& path, uint8_t channel, bool append) noexcept {
    stop_pcap_capture();
    pcap_channel_ = channel;
    bool opened = append
        ? dect_pcap_open_append(&pcap_, path.c_str())
        : dect_pcap_open(&pcap_, path.c_str());
    if (opened) {
        pcap_active_ = true;
        return true;
    }
    return false;
}

void PacketDecoder::stop_pcap_capture() noexcept {
    if (pcap_active_) {
        dect_pcap_close(&pcap_);
        pcap_active_ = false;
    }
}

void PacketDecoder::set_pcap_channel(uint8_t channel) noexcept {
    pcap_channel_ = channel;
}

bool PacketDecoder::start_audit_log(const std::string& path, bool append) noexcept {
    stop_audit_log();
    if (path.empty()) return false;
    audit_log_fp_ = std::fopen(path.c_str(), append ? "a" : "w");
    return audit_log_fp_ != nullptr;
}

void PacketDecoder::stop_audit_log() noexcept {
    if (audit_log_fp_) {
        std::fclose(audit_log_fp_);
        audit_log_fp_ = nullptr;
    }
}

void PacketDecoder::set_shared_pcap(dect_pcap_t* pcap, std::mutex* mtx, uint8_t channel) noexcept {
    stop_pcap_capture();
    shared_pcap_       = pcap;
    shared_pcap_mutex_ = mtx;
    pcap_channel_      = channel;
}

void PacketDecoder::set_shared_audit_log(FILE* fp, std::mutex* mtx) noexcept {
    stop_audit_log();
    shared_audit_fp_    = fp;
    shared_audit_mutex_ = mtx;
}

void PacketDecoder::write_pcap_packet(bool is_pp, uint8_t slot, uint8_t fn,
                                      const uint8_t af[8], const uint8_t* bf,
                                      size_t blen, uint8_t xcrc) noexcept {
    if (shared_pcap_) {
        if (shared_pcap_mutex_) {
            std::lock_guard<std::mutex> lock(*shared_pcap_mutex_);
            dect_pcap_write_packet(shared_pcap_, is_pp, pcap_channel_, slot, fn, af, bf, blen, xcrc);
        } else {
            dect_pcap_write_packet(shared_pcap_, is_pp, pcap_channel_, slot, fn, af, bf, blen, xcrc);
        }
    } else if (pcap_active_) {
        dect_pcap_write_packet(&pcap_, is_pp, pcap_channel_, slot, fn, af, bf, blen, xcrc);
    }
}

void PacketDecoder::set_cipher_key(int rx_id, const uint8_t ck[8], bool enable_decrypt) noexcept {
    if (rx_id < 0 || rx_id >= MAX_PARTS || !ck) return;
    PartState& ps = parts_[rx_id];
    memset(ps.ck, 0, sizeof(ps.ck));
    memcpy(ps.ck, ck, 8);
    ps.ck_len = 8;
    ps.has_ck = true;
    if (ps.cipher_algo == 0) ps.cipher_algo = 0x01;
    if (enable_decrypt) ps.cipher_active = true;
    ps.log_dirty = true;
}

void PacketDecoder::set_cipher_key_128(int rx_id, const uint8_t ck[16], uint8_t algo, bool enable_decrypt) noexcept {
    if (rx_id < 0 || rx_id >= MAX_PARTS || !ck) return;
    PartState& ps = parts_[rx_id];
    memcpy(ps.ck, ck, 16);
    ps.ck_len = 16;
    ps.has_ck = true;
    if (algo != 0) ps.cipher_algo = algo;
    else if (ps.cipher_algo == 0) ps.cipher_algo = 0x02;
    if (enable_decrypt) ps.cipher_active = true;
    ps.log_dirty = true;
}

void PacketDecoder::clear_cipher_key(int rx_id) noexcept {
    if (rx_id < 0 || rx_id >= MAX_PARTS) return;
    PartState& ps = parts_[rx_id];
    memset(ps.ck, 0, sizeof(ps.ck));
    ps.ck_len        = 0;
    ps.has_ck        = false;
    ps.cipher_active = false;
    ps.log_dirty     = true;
}

void PacketDecoder::set_cipher_active(int rx_id, bool active) noexcept {
    if (rx_id < 0 || rx_id >= MAX_PARTS) return;
    parts_[rx_id].cipher_active = active;
    parts_[rx_id].log_dirty     = true;
}

void PacketDecoder::set_default_cipher_key(const uint8_t ck[8], bool enable_decrypt) noexcept {
    if (!ck) return;
    memset(default_ck_, 0, sizeof(default_ck_));
    memcpy(default_ck_, ck, 8);
    default_ck_len_         = 8;
    default_algo_           = 0x01;
    has_default_ck_         = true;
    default_enable_decrypt_ = enable_decrypt;
    for (int i = 0; i < MAX_PARTS; ++i) {
        if (!parts_[i].active) continue;
        set_cipher_key(i, ck, enable_decrypt);
    }
}

void PacketDecoder::set_default_cipher_key_128(const uint8_t ck[16], uint8_t algo, bool enable_decrypt) noexcept {
    if (!ck) return;
    memcpy(default_ck_, ck, 16);
    default_ck_len_         = 16;
    default_algo_           = algo ? algo : 0x02;
    has_default_ck_         = true;
    default_enable_decrypt_ = enable_decrypt;
    for (int i = 0; i < MAX_PARTS; ++i) {
        if (!parts_[i].active) continue;
        set_cipher_key_128(i, ck, default_algo_, enable_decrypt);
    }
}

void PacketDecoder::clear_default_cipher_key() noexcept {
    memset(default_ck_, 0, sizeof(default_ck_));
    default_ck_len_         = 0;
    default_algo_           = 0;
    has_default_ck_         = false;
    default_enable_decrypt_ = false;
    for (int i = 0; i < MAX_PARTS; ++i) {
        if (!parts_[i].active) continue;
        clear_cipher_key(i);
    }
}

void PacketDecoder::parse_cipher_info_octet3(uint8_t octet3,
                                             bool& enable,
                                             uint8_t& algo_id) noexcept {
    enable  = (octet3 & 0x80u) != 0; // Bit 8: 1 = Enable, 0 = Disable
    algo_id = (octet3 & 0x7Fu);      // Bits 7..1: 0x01 = DSC, 0x02 = DSC2, 0x7F = proprietary
}

// ── CRC helpers ──────────────────────────────────────────────────────────────

uint16_t PacketDecoder::calc_rcrc(const uint8_t* data, unsigned len) noexcept {
    uint16_t crc = 0;
    while (len--) {
        unsigned idx = (crc >> 12) ^ (*data >> 4);
        crc = crc_table[idx & 0x0F] ^ (crc << 4);
        idx = (crc >> 12) ^ (*data >> 0);
        crc = crc_table[idx & 0x0F] ^ (crc << 4);
        ++data;
    }
    return crc ^ 0x0001;
}

uint8_t PacketDecoder::calc_xcrc(const uint8_t* b_field) noexcept {
    // Extract test bits (80 bits, 1 per 5th bit with interleaving) then
    // Compute the 5-bit DECT generator-polynomial CRC.
    uint8_t rbits[10] = {};
    uint32_t rbit_cnt = 0, rbyte_cnt = 0;
    uint8_t rbyte = 0;

    for (int i = 0; i <= (83 - 4); ++i) {
        uint32_t bi = (uint32_t)i + 48 * (1 + (i >> 4));
        uint32_t nb = bi >> 3;
        uint32_t bw = b_field[nb];

        rbyte <<= 1;
        rbyte |= (bw >> (7 - (bi - (nb << 3)))) & 1;

        if (++rbit_cnt == 8) {
            rbits[rbyte_cnt++] = rbyte;
            rbit_cnt = 0;
        }
    }

    const uint8_t gp = 0x10;
    uint8_t crc = rbits[0];
    int i = 0;
    while (i < 10) {
        uint8_t next = (i < 9) ? rbits[i + 1] : 0;
        ++i;
        for (int j = 0; j < 8; ) {
            while (!(crc & 0x80)) {
                crc <<= 1; crc |= !!(next & 0x80); next <<= 1;
                if (++j > 7) goto next_byte;
            }
            if (j > 7) break;
            crc <<= 1; crc |= !!(next & 0x80); next <<= 1;
            ++j;
            crc ^= gp;
        }
        next_byte:;
    }
    return crc >> 4;
}

uint8_t PacketDecoder::calc_xcrc_d80(const uint8_t* b_field) noexcept {
    // EN 300 175-3 Clause 6.2.5.4: Double slot (2-level modulation) m = 164:
    // r_i = b_{i + 64*(1 + INT(i/16))} for 0 <= i <= 159 (160 test bits = 20 bytes)
    uint8_t rbits[20] = {};
    uint32_t rbit_cnt = 0, rbyte_cnt = 0;
    uint8_t rbyte = 0;

    for (int i = 0; i <= 159; ++i) {
        uint32_t bi = (uint32_t)i + 64u * (1u + (uint32_t)(i >> 4));
        uint32_t nb = bi >> 3;
        uint32_t bw = b_field[nb];

        rbyte <<= 1;
        rbyte |= (bw >> (7 - (bi - (nb << 3)))) & 1u;

        if (++rbit_cnt == 8) {
            rbits[rbyte_cnt++] = rbyte;
            rbit_cnt = 0;
        }
    }

    const uint8_t gp = 0x10;
    uint8_t crc = rbits[0];
    int i = 0;
    while (i < 20) {
        uint8_t next = (i < 19) ? rbits[i + 1] : 0;
        ++i;
        for (int j = 0; j < 8; ) {
            while (!(crc & 0x80)) {
                crc <<= 1; crc |= !!(next & 0x80); next <<= 1;
                if (++j > 7) goto next_byte_d80;
            }
            if (j > 7) break;
            crc <<= 1; crc |= !!(next & 0x80); next <<= 1;
            ++j;
            crc ^= gp;
        }
        next_byte_d80:;
    }
    return crc >> 4;
}

void PacketDecoder::descramble(const uint8_t* b_field_in,
                               uint8_t*       nibbles_out,
                               uint8_t        frame_number) noexcept {
    uint8_t offset = frame_number % 8;
    for (int i = 0; i < 40; ++i) {
        uint8_t descrt = b_field_in[i] ^ scrt[offset][i % 31];
        nibbles_out[2*i]   = (descrt >> 4) & 0xF;
        nibbles_out[2*i+1] =  descrt       & 0xF;
    }
}

void PacketDecoder::descramble_d80(const uint8_t* b_field_in,
                                   uint8_t*       b_field_out,
                                   uint8_t        frame_number) noexcept {
    uint8_t offset = frame_number % 8;
    for (int i = 0; i < 100; ++i) {
        b_field_out[i] = b_field_in[i] ^ scrt[offset][i % 31];
    }
}

// ── A-field decode ────────────────────────────────────────────────────────────
// The packet bits stream (388 bits) starts with the D-field (no sync).
// Layout: bits[0..63] = A-field (packed MSB first), bits[64..383] = B-field,
// bits[384..387] = X-CRC.
//
// We unpack the 64 A-field bits into 8 bytes, then validate RCRC.

bool PacketDecoder::decode_afield(const uint8_t* bits, uint16_t bit_len, int rx_id) noexcept {
    PartState& ps = parts_[rx_id];

    // Pack 64 bits -> 8 bytes
    uint8_t af[8] = {};
    for (int i = 0; i < 64; ++i)
        af[i >> 3] = (af[i >> 3] << 1) | (bits[i] & 1);

    // Validate RCRC-16 (bytes 0–5 protected by bytes 6–7)
    uint16_t rcrc_recv = ((uint16_t)af[6] << 8) | af[7];
    uint16_t rcrc_calc = calc_rcrc(af, 6);
    if (rcrc_calc != rcrc_recv) {
        ++ps.bad_crc_cnt;
        return false;
    }
    memcpy(ps.last_af, af, 8);
    ps.has_last_af = true;

    uint8_t header = af[0];
    uint8_t ta     = (header >> 5) & 0x07; // TA field (message type)

    switch (ta) {
    case 0: // Ct C-channel segment 0
    case 1: { // Ct C-channel segment 1
        uint8_t c_seg[5];
        memcpy(c_seg, &af[1], 5);
        const PartState* auth = &ps;
        if (ps.type == PartType::PP && ps.pair_rx_id >= 0)
            auth = &parts_[ps.pair_rx_id];
#ifdef DEDECTIVE_WITH_DSC
        if (ps.cipher_active && auth->has_ck && auth->mfn_synced) {
            bool is_d80 = (bit_len >= D80_D_FIELD_BITS);
            uint8_t ks[DSC_D80_KEYSTREAM_BYTES];
            bool use_dsc2 = (auth->cipher_algo == 0x02) ||
                            (auth->cipher_algo == 0 && auth->ck_len == DSC2_KEY_BYTES);
            if (use_dsc2) {
                uint8_t ck128[DSC2_KEY_BYTES];
                const uint8_t* key_ptr = auth->ck;
                if (auth->ck_len != DSC2_KEY_BYTES) {
                    dsc2_extend_key_64(auth->ck, ck128);
                    key_ptr = ck128;
                }
                if (is_d80) dsc2_keystream_d80(key_ptr, auth->frame_number, auth->multiframe_number, ks);
                else        dsc2_keystream_d32(key_ptr, auth->frame_number, auth->multiframe_number, ks);
            } else {
                uint64_t iv = dsc_build_iv_basic(auth->frame_number, auth->multiframe_number);
                if (is_d80) dsc_keystream_d80(auth->ck, iv, ks);
                else        dsc_keystream(auth->ck, iv, ks);
            }
            dsc_direction_t dir = (ps.type == PartType::PP) ? DSC_DIR_PP_TO_FP : DSC_DIR_FP_TO_PP;
            uint8_t plain_t[DSC_AFIELD_TAIL_BYTES];
            dsc_decrypt_afield_ct(ks, is_d80 ? DSC_D80_SEG_BYTES : DSC_SEG_BYTES, dir, c_seg, plain_t);
            memcpy(c_seg, plain_t, 5);
            ps.audit.saw_sig_enc = true;
        }
#else
        (void)bit_len;
#endif
        if (!ps.cipher_active || auth->has_ck) {
            feed_cchannel_segment(rx_id, c_seg);
        }
        break;
    }
    case 2: { // MT — MAC control (EN 300 175-3 Clause 7.2.5.7 / EN 300 444 Table 103)
        uint8_t mt_hdr = (af[1] >> 4) & 0x0Fu;
        uint8_t mt_cmd = af[1] & 0x0Fu;
        if (mt_hdr == 5u) { // Encryption control
            bool next_active = ps.cipher_active;
            bool changed = false;
            if (mt_cmd == 0x1u || mt_cmd == 0x9u || mt_cmd == 0x2u || mt_cmd == 0xAu) {
                next_active = true; // START.CONF / START.GRANT
                changed = true;
            } else if (mt_cmd == 0x5u || mt_cmd == 0x6u || mt_cmd == 0xBu) {
                next_active = false; // STOP.CONF / STOP.GRANT / START.REJECT
                changed = true;
            }
            if (changed && next_active != ps.cipher_active) {
                ps.cipher_active = next_active;
                if (next_active) {
                    if (shared_audit_mutex_) {
                        std::lock_guard<std::mutex> lock(*shared_audit_mutex_);
                        dect_audit_on_cipher_enabled(&ps.audit, active_audit_fp(), rx_id);
                    } else {
                        dect_audit_on_cipher_enabled(&ps.audit, active_audit_fp(), rx_id);
                    }
                }
                ps.log_dirty = true;
                if (ps.pair_rx_id >= 0) {
                    parts_[ps.pair_rx_id].cipher_active = next_active;
                    parts_[ps.pair_rx_id].log_dirty = true;
                }
            }
        }
        break;
    }
    case 3: // Identification — contains RFPI (base) or IPUI (portable)
        for (int i = 0; i < 5; ++i) ps.part_id[i] = af[1 + i];
        ps.part_id_rcvd = true;
        break;
    case 4: { // Qt — multiframe sync / system info (frame 8 of 16)
        ps.frame_number = 8;
        if (!ps.qt_rcvd) {
            ps.qt_rcvd   = true;
            ps.log_dirty = true;
            // Fresh G.721/G.722 state — any pre-sync state would be from garbage
            g72x_init_state(&ps.g721_state);
        dect_audit_init(&ps.audit);
            if (ps.g722_state) {
                g722_decoder_destroy(ps.g722_state);
                ps.g722_state = nullptr;
            }
        }

        uint8_t qh = (af[1] >> 4) & 0x0F; // Bits a8..a11
        if (qh == 3) {
            // Standard FP capabilities (EN 300 175-5 Annex F): a37 = DSC supported
            bool dsc = (bits[37] & 1) != 0;
            if (dsc != ps.dsc_supported) {
                ps.dsc_supported = dsc;
                ps.log_dirty     = true;
            }
        } else if (qh == 6) {
            // 24-bit Multiframe number (a24..a47 -> af[3..5])
            uint32_t mfn = ((uint32_t)af[3] << 16) |
                           ((uint32_t)af[4] << 8)  |
                            (uint32_t)af[5];
            if (mfn != ps.multiframe_number || !ps.mfn_synced) {
                ps.multiframe_number = mfn;
                ps.mfn_synced        = true;
            }
        } else if (qh == 11) {
            // Extended FP capabilities part 2 (TS 102 527-1, Table 22):
            // a43 = DSAA2 supported, a44 = DSC2 supported
            bool dsaa2 = (bits[43] & 1) != 0;
            bool dsc2  = (bits[44] & 1) != 0;
            if (dsaa2 != ps.dsaa2_supported || dsc2 != ps.dsc2_supported) {
                ps.dsaa2_supported = dsaa2;
                ps.dsc2_supported  = dsc2;
                ps.log_dirty       = true;
            }
        }
        break;
    }
    default:
        break;
    }

    // Voice presence: A-field bits[1..3] == 0 means voice
    bool voice = ((header >> 1) & 7) == 0;
    if (voice != ps.voice_present) {
        ps.voice_present = voice;
        ps.log_dirty     = true;
    }

    return true;
}


void PacketDecoder::feed_cchannel_segment(int rx_id, const uint8_t seg[5]) noexcept {
    PartState& ps = parts_[rx_id];
    if (static_cast<size_t>(ps.c_len) + 5u > sizeof(ps.c_buf)) {
        // Slide window by 5 bytes
        memmove(ps.c_buf, ps.c_buf + 5, sizeof(ps.c_buf) - 5);
        ps.c_len = sizeof(ps.c_buf) - 5;
    }
    memcpy(ps.c_buf + ps.c_len, seg, 5);
    ps.c_len += 5;

    // Scan buffer for a LAPC frame carrying a Mobility Management (PD=0x05) cipher message
    for (uint8_t off = 0; off + 7 <= ps.c_len; ++off) {
        uint8_t len_oct = ps.c_buf[off + 2];
        if ((len_oct & 0x01u) == 0) continue; // EL bit must be 1
        uint8_t nwk_len = static_cast<uint8_t>(len_oct >> 2);
        if (nwk_len < 4 || nwk_len > 58) continue;
        if (off + 3 + nwk_len > ps.c_len) continue;

        const uint8_t* nwk = &ps.c_buf[off + 3];
        uint8_t pd = (nwk[0] & 0x0Fu);
        if (pd == 0x03u) {
            if (shared_audit_mutex_) {
                std::lock_guard<std::mutex> lock(*shared_audit_mutex_);
                dect_audit_inspect_cc_nwk(&ps.audit, nwk, nwk_len, ps.cipher_active, active_audit_fp(), rx_id);
            } else {
                dect_audit_inspect_cc_nwk(&ps.audit, nwk, nwk_len, ps.cipher_active, active_audit_fp(), rx_id);
            }
            ps.log_dirty = true;
            ps.c_len = 0;
            return;
        }
        if (pd != 0x05u) continue; // PD != MM

        uint8_t msg_type = nwk[1];
        if (msg_type == 0x4Cu || msg_type == 0x4Eu) {
            // {CIPHER-REQUEST} (0x4C) or {CIPHER-SUGGEST} (0x4E):
            // First mandatory IE is <<CIPHER-INFO>> (EI = 0x19)
            if (nwk[2] == 0x19u && nwk[3] >= 2 && 4 < nwk_len) {
                bool enable = false;
                uint8_t algo = 0;
                parse_cipher_info_octet3(nwk[4], enable, algo);
                ps.cipher_algo = algo;
                if (msg_type == 0x4Cu) {
                    if (enable && ps.has_ck) ps.cipher_active = true;
                    else if (!enable) ps.cipher_active = false;
                }
                if (ps.pair_rx_id >= 0) {
                    parts_[ps.pair_rx_id].cipher_algo = algo;
                    if (msg_type == 0x4Cu) {
                        if (enable && parts_[ps.pair_rx_id].has_ck)
                            parts_[ps.pair_rx_id].cipher_active = true;
                        else if (!enable)
                            parts_[ps.pair_rx_id].cipher_active = false;
                    }
                    parts_[ps.pair_rx_id].log_dirty = true;
                }
                ps.log_dirty = true;
                ps.c_len = 0;
                return;
            }
        } else if (msg_type == 0x4Fu) {
            // {CIPHER-REJECT} (0x4F): scan for optional <<CIPHER-INFO>> (0x19)
            for (uint8_t pos = 2; pos + 3 < nwk_len; ) {
                uint8_t ei = nwk[pos];
                if ((ei & 0x80u) != 0) {
                    pos += 1;
                    continue;
                }
                uint8_t ie_len = nwk[pos + 1];
                if (pos + 2 + ie_len > nwk_len) break;
                if (ei == 0x19u && ie_len >= 2) {
                    bool enable = false;
                    uint8_t algo = 0;
                    parse_cipher_info_octet3(nwk[pos + 2], enable, algo);
                    ps.cipher_algo = algo;
                    if (ps.pair_rx_id >= 0) {
                        parts_[ps.pair_rx_id].cipher_algo = algo;
                        parts_[ps.pair_rx_id].log_dirty = true;
                    }
                    ps.log_dirty = true;
                    ps.c_len = 0;
                    return;
                }
                pos += static_cast<uint8_t>(2 + ie_len);
            }
        } else if (msg_type == 0x42u) {
            // {KEY-ALLOCATE} (0x42): extract <<RS>> (0x0E) for pairing RS
            uint8_t rs_p[8] = {};
            bool got_rs = false;
            for (uint8_t pos = 2; pos + 2 < nwk_len; ) {
                uint8_t ei = nwk[pos];
                if ((ei & 0x80u) != 0) { pos += 1; continue; }
                uint8_t ie_len = nwk[pos + 1];
                if (pos + 2 + ie_len > nwk_len) break;
                if (ei == 0x0Eu && ie_len >= 8) {
                    memcpy(rs_p, &nwk[pos + 2], 8);
                    got_rs = true;
                }
                pos += static_cast<uint8_t>(2 + ie_len);
            }
            if (got_rs) {
                memcpy(ps.rs_pairing, rs_p, 8);
                ps.has_rs_pairing = true;
                if (ps.pair_rx_id >= 0) {
                    memcpy(parts_[ps.pair_rx_id].rs_pairing, rs_p, 8);
                    parts_[ps.pair_rx_id].has_rs_pairing = true;
                }
#ifdef DEDECTIVE_WITH_DSC
                if (auth_log_fp_) {
                    std::fprintf(auth_log_fp_, "[KEY-ALLOCATE] RS_pairing=");
                    for (int k = 0; k < 8; ++k) std::fprintf(auth_log_fp_, "%02X", rs_p[k]);
                    std::fprintf(auth_log_fp_, "\n");
                    std::fflush(auth_log_fp_);
                }
#endif
                ps.c_len = 0;
                return;
            }
        } else if (msg_type == 0x40u) {
            // {AUTHENTICATION-REQUEST} (0x40): extract <<RAND>> (0x0C) & <<RS>> (0x0E)
            uint8_t rs_a[8] = {}, rand_f[8] = {};
            bool got_rs = false, got_rand = false;
            for (uint8_t pos = 2; pos + 2 < nwk_len; ) {
                uint8_t ei = nwk[pos];
                if ((ei & 0x80u) != 0) { pos += 1; continue; }
                uint8_t ie_len = nwk[pos + 1];
                if (pos + 2 + ie_len > nwk_len) break;
                if (ei == 0x0Eu && ie_len == 8) {
                    memcpy(rs_a, &nwk[pos + 2], 8);
                    got_rs = true;
                } else if (ei == 0x0Cu && ie_len >= 8) {
                    memcpy(rand_f, &nwk[pos + 2], 8);
                    got_rand = true;
                }
                pos += static_cast<uint8_t>(2 + ie_len);
            }
            if (got_rs && got_rand) {
                memcpy(ps.last_rs_auth, rs_a, 8);
                memcpy(ps.last_rand_f, rand_f, 8);
                ps.has_auth_req = true;
                ps.has_auth_res = false;
                if (ps.pair_rx_id >= 0) {
                    memcpy(parts_[ps.pair_rx_id].last_rs_auth, rs_a, 8);
                    memcpy(parts_[ps.pair_rx_id].last_rand_f, rand_f, 8);
                    parts_[ps.pair_rx_id].has_auth_req = true;
                    parts_[ps.pair_rx_id].has_auth_res = false;
                }
#ifdef DEDECTIVE_WITH_DSC
                if (auth_log_fp_) {
                    std::fprintf(auth_log_fp_, "[AUTH-REQUEST] RS_auth=");
                    for (int k = 0; k < 8; ++k) std::fprintf(auth_log_fp_, "%02X", rs_a[k]);
                    std::fprintf(auth_log_fp_, " RAND_F=");
                    for (int k = 0; k < 8; ++k) std::fprintf(auth_log_fp_, "%02X", rand_f[k]);
                    std::fprintf(auth_log_fp_, "\n");
                    std::fflush(auth_log_fp_);
                }
#endif
                ps.c_len = 0;
                return;
            }
        } else if (msg_type == 0x41u) {
            // {AUTHENTICATION-REPLY} (0x41): extract <<RES>> (0x0D)
            uint8_t res1[4] = {};
            bool got_res = false;
            for (uint8_t pos = 2; pos + 2 < nwk_len; ) {
                uint8_t ei = nwk[pos];
                if ((ei & 0x80u) != 0) { pos += 1; continue; }
                uint8_t ie_len = nwk[pos + 1];
                if (pos + 2 + ie_len > nwk_len) break;
                if (ei == 0x0Du && ie_len >= 4) {
                    memcpy(res1, &nwk[pos + 2], 4);
                    got_res = true;
                }
                pos += static_cast<uint8_t>(2 + ie_len);
            }
            if (got_res) {
                memcpy(ps.last_res1, res1, 4);
                ps.has_auth_res = true;
                ps.audit.saw_pt_auth = true;
                if (ps.pair_rx_id >= 0) {
                    parts_[ps.pair_rx_id].audit.saw_pt_auth = true;
                }
                const PartState* auth_src = &ps;
                if (!ps.has_auth_req && ps.pair_rx_id >= 0) {
                    auth_src = &parts_[ps.pair_rx_id];
                }
#ifdef DEDECTIVE_WITH_DSC
                if (auth_log_fp_) {
                    std::fprintf(auth_log_fp_, "[AUTH-REPLY] RES1=");
                    for (int k = 0; k < 4; ++k) std::fprintf(auth_log_fp_, "%02X", res1[k]);
                    std::fprintf(auth_log_fp_, "\n");
                    if (auth_src->has_auth_req) {
                        if (auth_src->has_rs_pairing) {
                            std::fprintf(auth_log_fp_, "  dsc_crack pin-sweep ");
                            for (int k = 0; k < 8; ++k) std::fprintf(auth_log_fp_, "%02X", auth_src->rs_pairing[k]);
                            std::fprintf(auth_log_fp_, " ");
                            for (int k = 0; k < 8; ++k) std::fprintf(auth_log_fp_, "%02X", auth_src->last_rs_auth[k]);
                            std::fprintf(auth_log_fp_, " ");
                            for (int k = 0; k < 8; ++k) std::fprintf(auth_log_fp_, "%02X", auth_src->last_rand_f[k]);
                            std::fprintf(auth_log_fp_, " ");
                            for (int k = 0; k < 4; ++k) std::fprintf(auth_log_fp_, "%02X", res1[k]);
                            std::fprintf(auth_log_fp_, "\n");
                        }
                        std::fprintf(auth_log_fp_, "  dsc_crack prng-sweep 0000 ");
                        for (int k = 0; k < 8; ++k) std::fprintf(auth_log_fp_, "%02X", auth_src->last_rs_auth[k]);
                        std::fprintf(auth_log_fp_, " ");
                        for (int k = 0; k < 8; ++k) std::fprintf(auth_log_fp_, "%02X", auth_src->last_rand_f[k]);
                        std::fprintf(auth_log_fp_, " ");
                        for (int k = 0; k < 4; ++k) std::fprintf(auth_log_fp_, "%02X", res1[k]);
                        std::fprintf(auth_log_fp_, "\n");
                    }
                    std::fflush(auth_log_fp_);
                }
#endif
                ps.c_len = 0;
                return;
            }
        }
    }
}

// ── B-field voice decode ─────────────────────────────────────────────────
// Extract B-field (bits 64–383), validate X-CRC (bits 384–387),
// optionally decrypt (between X-CRC and descramble), descramble,
// decode G.721 ADPCM -> 80 x int16_t PCM samples, emit via voice callback.

void PacketDecoder::decode_bfield(const uint8_t* bits, uint16_t bit_len, int rx_id) noexcept {
    PartState& ps = parts_[rx_id];
    if (!ps.active) return;
    bool is_d80 = (bit_len >= D80_D_FIELD_BITS);

    // Authoritative parameters (use paired RFP when available)
    const PartState* auth = &ps;
    if (ps.type == PartType::PP && ps.pair_rx_id >= 0)
        auth = &parts_[ps.pair_rx_id];
    uint8_t fn = auth->frame_number;

    // Export signaling/idle packets to PCAP even when no voice channel is active
    if (!is_d80 && !ps.voice_present) {
        if (has_pcap_output() && ps.has_last_af) {
            uint8_t b_raw[40] = {};
            for (int i = 0; i < 320; ++i)
                b_raw[i >> 3] = (b_raw[i >> 3] << 1) | (bits[64 + i] & 1);
            uint8_t x_raw = static_cast<uint8_t>(
                ((bits[384] & 1) << 3) | ((bits[385] & 1) << 2) |
                ((bits[386] & 1) << 1) |  (bits[387] & 1));
            write_pcap_packet(ps.type == PartType::PP, ps.slot, fn, ps.last_af, b_raw, 40, x_raw);
        }
        return;
    }

    if (!is_d80 && !on_voice_ && !has_pcap_output()
#ifdef DEDECTIVE_WITH_DSC
        && !ks_capture_active_
#endif
    ) return;
    if (is_d80 && !on_d80_ && !on_voice_ && !has_pcap_output()) return;

    // Must have Qt sync for correct frame_number — without it, descrambling
    // produces garbage that corrupts G.721 state irreversibly.
    if (!ps.qt_rcvd) {
        ++ps.voice_skipped;
        if (has_pcap_output() && ps.has_last_af) {
            size_t blen = is_d80 ? 100u : 40u;
            uint8_t b_raw[100] = {};
            for (size_t i = 0; i < blen * 8u; ++i)
                b_raw[i >> 3] = (b_raw[i >> 3] << 1) | (bits[64 + i] & 1);
            size_t xoff = is_d80 ? 864u : 384u;
            uint8_t x_raw = static_cast<uint8_t>(
                ((bits[xoff] & 1) << 3) | ((bits[xoff + 1] & 1) << 2) |
                ((bits[xoff + 2] & 1) << 1) | (bits[xoff + 3] & 1));
            write_pcap_packet(ps.type == PartType::PP, ps.slot, fn, ps.last_af, b_raw, blen, x_raw);
        }
        return;
    }

    if (is_d80) {
        // Pack 800 B-field bits (1-bit-per-byte) into 100 bytes
        uint8_t b_field[100] = {};
        for (int i = 0; i < 800; ++i)
            b_field[i >> 3] = (b_field[i >> 3] << 1) | (bits[64 + i] & 1);

        // Extract X-CRC from bits 864..867
        uint8_t x_received = 0;
        x_received |= (bits[864] & 1) << 3;
        x_received |= (bits[865] & 1) << 2;
        x_received |= (bits[866] & 1) << 1;
        x_received |= (bits[867] & 1);

        uint8_t xcrc = calc_xcrc_d80(b_field);
        if (xcrc != x_received) {
            ++ps.voice_xcrc_fail;
            return;
        }

        const uint8_t* b_for_descramble = b_field;
#ifdef DEDECTIVE_WITH_DSC
        uint8_t b_plain[DSC_D80_BFIELD_BYTES] = {};
        if (auth->cipher_active && auth->mfn_synced) {
            uint64_t iv_aud = dsc_build_iv_basic(fn, auth->multiframe_number);
            uint8_t  dir_aud = (ps.type == PartType::PP) ? 1u : 0u;
            bool reused = false;
            if (shared_audit_mutex_) {
                std::lock_guard<std::mutex> lock(*shared_audit_mutex_);
                reused = dect_audit_check_iv(&ps.audit, iv_aud, dir_aud, active_audit_fp(), rx_id);
            } else {
                reused = dect_audit_check_iv(&ps.audit, iv_aud, dir_aud, active_audit_fp(), rx_id);
            }
            if (reused) ps.log_dirty = true;
        }
        if (auth->has_ck && auth->cipher_active && auth->mfn_synced) {
            uint8_t ks80[DSC_D80_KEYSTREAM_BYTES];
            bool use_dsc2 = (auth->cipher_algo == 0x02) ||
                            (auth->cipher_algo == 0 && auth->ck_len == DSC2_KEY_BYTES);
            if (use_dsc2) {
                uint8_t ck128[DSC2_KEY_BYTES];
                const uint8_t* key_ptr = auth->ck;
                if (auth->ck_len != DSC2_KEY_BYTES) {
                    dsc2_extend_key_64(auth->ck, ck128);
                    key_ptr = ck128;
                }
                dsc2_keystream_d80(key_ptr, fn, auth->multiframe_number, ks80);
            } else {
                uint64_t iv = dsc_build_iv_basic(fn, auth->multiframe_number);
                dsc_keystream_d80(auth->ck, iv, ks80);
            }

            dsc_direction_t dir = (ps.type == PartType::PP)
                                  ? DSC_DIR_PP_TO_FP
                                  : DSC_DIR_FP_TO_PP;
            if (bfield_format_ == 1u) {
                dsc_decrypt_d80_bfield_protected_single(ks80, dir, b_field, b_plain);
            } else if (bfield_format_ == 2u) {
                dsc_decrypt_d80_bfield_protected_multi(ks80, dir, b_field, b_plain);
            } else {
                dsc_decrypt_d80_bfield_unprotected(ks80, dir, b_field, b_plain);
            }
            b_for_descramble = b_plain;
        }
#endif
        if (has_pcap_output() && ps.has_last_af) {
            write_pcap_packet(ps.type == PartType::PP, ps.slot, fn, ps.last_af, b_for_descramble, 100, x_received);
        }
        uint8_t b_descrambled[100];
        descramble_d80(b_for_descramble, b_descrambled, fn);
        ++ps.voice_frames_ok;
        if (on_d80_) on_d80_(rx_id, b_descrambled, 100);

        if (ps.voice_present && on_voice_) {
            uint8_t g722_bytes[80];
            if (bfield_format_ == 2u) {
                // Multisubfield: 10 subfields x (8 bytes data + 2 bytes CRC)
                for (int sf = 0; sf < 10; ++sf) {
                    memcpy(g722_bytes + sf * 8, b_descrambled + sf * 10, 8);
                }
            } else {
                // Unprotected or singlesubfield (RB0 at bytes 96..99): first 80 bytes are 64 kbit/s G.722
                memcpy(g722_bytes, b_descrambled, 80);
            }
            if (!ps.g722_state) {
                ps.g722_state = g722_decoder_new(64000, G722_SAMPLE_RATE_8000);
            }
            if (ps.g722_state) {
                int16_t pcm[80];
                int n_out = g722_decode(ps.g722_state, g722_bytes, 80, pcm);
                if (n_out > 0) {
                    on_voice_(rx_id, pcm, static_cast<size_t>(n_out));
                }
            }
        }
        return;
    }

    // Standard P32 (320-bit B-field -> 40 bytes)
    uint8_t b_field[40] = {};
    for (int i = 0; i < 320; ++i)
        b_field[i >> 3] = (b_field[i >> 3] << 1) | (bits[64 + i] & 1);

    // Extract X-CRC from bits 384–387
    uint8_t x_received = 0;
    x_received |= (bits[384] & 1) << 3;
    x_received |= (bits[385] & 1) << 2;
    x_received |= (bits[386] & 1) << 1;
    x_received |= (bits[387] & 1);

    uint8_t xcrc = calc_xcrc(b_field);
    if (xcrc != x_received) {
        ++ps.voice_xcrc_fail;
        if (on_voice_) {
            int16_t pcm[80];
            for (int i = 0; i < 80; ++i)
                pcm[i] = static_cast<int16_t>(
                    g721_decoder(0, AUDIO_ENCODING_LINEAR, &ps.g721_state));
            on_voice_(rx_id, pcm, 80);
        }
        return;
    }

    const uint8_t* b_for_descramble = b_field;

#ifdef DEDECTIVE_WITH_DSC
    uint8_t b_plain[DSC_BFIELD_BYTES] = {};
    if (auth->cipher_active && auth->mfn_synced) {
        uint64_t iv_aud = dsc_build_iv_basic(fn, auth->multiframe_number);
        uint8_t  dir_aud = (ps.type == PartType::PP) ? 1u : 0u;
        bool reused = false;
        if (shared_audit_mutex_) {
            std::lock_guard<std::mutex> lock(*shared_audit_mutex_);
            reused = dect_audit_check_iv(&ps.audit, iv_aud, dir_aud, active_audit_fp(), rx_id);
        } else {
            reused = dect_audit_check_iv(&ps.audit, iv_aud, dir_aud, active_audit_fp(), rx_id);
        }
        if (reused) ps.log_dirty = true;
    }
    if (auth->has_ck && auth->cipher_active && auth->mfn_synced) {
        uint8_t ks[DSC_KEYSTREAM_BYTES];
        bool use_dsc2 = (auth->cipher_algo == 0x02) ||
                        (auth->cipher_algo == 0 && auth->ck_len == DSC2_KEY_BYTES);
        if (use_dsc2) {
            if (auth->ck_len == DSC2_KEY_BYTES) {
                dsc2_keystream_d32(auth->ck, fn, auth->multiframe_number, ks);
            } else {
                uint8_t ck128[DSC2_KEY_BYTES];
                dsc2_extend_key_64(auth->ck, ck128);
                dsc2_keystream_d32(ck128, fn, auth->multiframe_number, ks);
            }
        } else {
            uint64_t iv = dsc_build_iv_basic(fn, auth->multiframe_number);
            dsc_keystream(auth->ck, iv, ks);
        }

        dsc_direction_t dir = (ps.type == PartType::PP)
                              ? DSC_DIR_PP_TO_FP
                              : DSC_DIR_FP_TO_PP;
        if (bfield_format_ == 1u) {
            dsc_decrypt_bfield_protected_single(ks, dir, b_field, b_plain);
        } else if (bfield_format_ == 2u) {
            dsc_decrypt_bfield_protected_multi(ks, dir, b_field, b_plain);
        } else {
            dsc_decrypt_bfield_unprotected(ks, dir, b_field, b_plain);
        }
        b_for_descramble = b_plain;
    } else if (ks_capture_active_ && auth->cipher_active && !auth->has_ck && auth->mfn_synced) {
        uint64_t iv = dsc_build_iv_basic(fn, auth->multiframe_number);
        dsc_direction_t dir = (ps.type == PartType::PP)
                              ? DSC_DIR_PP_TO_FP
                              : DSC_DIR_FP_TO_PP;
        dsc_collector_write_frame(&ks_collector_, iv, dir, ps.slot, b_field);
        dsc_collector_try_b_silence(&ks_collector_, iv, dir, b_field);
    }
#endif

    if (has_pcap_output() && ps.has_last_af) {
        write_pcap_packet(ps.type == PartType::PP, ps.slot, fn, ps.last_af, b_for_descramble, 40, x_received);
    }

    if (on_voice_) {
        // Descramble B-field -> 80 G.721 ADPCM nibbles
        uint8_t nibbles[80];
        descramble(b_for_descramble, nibbles, fn);

        // Decode G.721 ADPCM -> PCM
        int16_t pcm[80];
        for (int i = 0; i < 80; ++i)
            pcm[i] = static_cast<int16_t>(
                g721_decoder(nibbles[i], AUDIO_ENCODING_LINEAR, &ps.g721_state));

        ++ps.voice_frames_ok;
        on_voice_(rx_id, pcm, 80);
    }
}

// ── helpers ──────────────────────────────────────────────────────────────

bool PacketDecoder::ids_equal(const uint8_t* a, const uint8_t* b) noexcept {
    for (int i = 0; i < 5; ++i) if (a[i] != b[i]) return false;
    return true;
}

void PacketDecoder::try_pair(int rx_id) noexcept {
    PartState& me = parts_[rx_id];
    if (me.pair_rx_id >= 0 || !me.part_id_rcvd || me.type != PartType::PP) return;

    for (int i = 0; i < MAX_PARTS; ++i) {
        if (i == rx_id) continue;
        PartState& other = parts_[i];
        if (!other.active) continue;
        if (!other.part_id_rcvd) continue;
        if (ids_equal(me.part_id, other.part_id)) {
            me.pair_rx_id    = i;
            other.pair_rx_id = rx_id;
        }
    }
}

void PacketDecoder::publish_update() noexcept {
    if (!on_update_) return;
    PartInfo info[MAX_PARTS];
    int count = 0;
    for (int i = 0; i < MAX_PARTS; ++i) {
        const PartState& ps = parts_[i];
        if (!ps.active) continue;
        PartInfo& pi        = info[count++];
        pi.rx_id            = i;
        pi.type             = ps.type;
        pi.voice_present    = ps.voice_present;
        pi.part_id_valid    = ps.part_id_rcvd;
        pi.qt_synced        = ps.qt_rcvd;
        pi.slot             = ps.slot;
        pi.cipher_active    = ps.cipher_active;
        pi.cipher_algo      = ps.cipher_algo;
        pi.dsc_supported    = ps.dsc_supported;
        pi.dsaa2_supported  = ps.dsaa2_supported;
        pi.dsc2_supported   = ps.dsc2_supported;
        pi.multiframe_num   = ps.multiframe_number;
        pi.mfn_synced       = ps.mfn_synced;
        pi.packets_ok       = ps.packet_cnt;
        pi.packets_bad_crc  = ps.bad_crc_cnt;
        pi.voice_frames_ok  = ps.voice_frames_ok;
        pi.voice_xcrc_fail  = ps.voice_xcrc_fail;
        pi.voice_skipped    = ps.voice_skipped;
        pi.security_level   = dect_audit_security_level(&ps.audit);
        pi.iv_reuse_count   = ps.audit.iv_reuse_count;
        pi.late_encryption  = ps.audit.late_encryption_warned;
        memcpy(pi.part_id, ps.part_id, 5);
    }
    on_update_(info, count);
}

// ── Public interface ──────────────────────────────────────────────────────────

void PacketDecoder::process_packet(const ReceivedPacket& pkt) noexcept {
    int rx_id = pkt.rx_id;
    if (rx_id < 0 || rx_id >= MAX_PARTS) return;

    PartState& ps = parts_[rx_id];

    if (ps.active) {
        uint64_t seq_diff = (pkt.rx_seq - ps.rx_seq) & 0x1F;

        // Fill missed frames with G.721 zero-input continuation.
        if (seq_diff > 1 && seq_diff <= 8 &&
            ps.qt_rcvd && ps.voice_present && on_voice_) {
            for (uint64_t gap = 0; gap < seq_diff - 1; ++gap) {
                int16_t pcm[80];
                for (int i = 0; i < 80; ++i)
                    pcm[i] = static_cast<int16_t>(
                        g721_decoder(0, AUDIO_ENCODING_LINEAR, &ps.g721_state));
                on_voice_(rx_id, pcm, 80);
            }
        }

        uint32_t next_fn = (uint32_t)ps.frame_number + (uint32_t)seq_diff;
        if (pkt.type == PartType::RFP) {
            if (ps.mfn_synced && next_fn >= 16) {
                ps.multiframe_number = (ps.multiframe_number + (next_fn >> 4)) & 0xFFFFFFu;
            }
            ps.frame_number = (uint8_t)(next_fn & 0x0F);
            // Propagate frame/multiframe number to paired PP if present
            if (ps.pair_rx_id >= 0) {
                parts_[ps.pair_rx_id].frame_number      = ps.frame_number;
                parts_[ps.pair_rx_id].multiframe_number = ps.multiframe_number;
                parts_[ps.pair_rx_id].mfn_synced        = ps.mfn_synced;
            }
        } else { // PP
            // Once paired, PP frame_number is always driven by RFP.
            if (ps.pair_rx_id < 0) {
                if (ps.mfn_synced && next_fn >= 16) {
                    ps.multiframe_number = (ps.multiframe_number + (next_fn >> 4)) & 0xFFFFFFu;
                }
                ps.frame_number = (uint8_t)(next_fn & 0x0F);
            }
        }

        ps.rx_seq = pkt.rx_seq;
        ps.slot   = pkt.rx_slot;
        ++ps.packet_cnt;
    } else {
        // New part
        ps.active            = true;
        ps.type              = pkt.type;
        ps.frame_number      = 0;
        ps.slot              = pkt.rx_slot;
        ps.rx_seq            = pkt.rx_seq;
        ps.voice_present     = false;
        ps.packet_cnt        = 0;
        ps.bad_crc_cnt       = 0;
        ps.part_id_rcvd      = false;
        ps.qt_rcvd           = false;
        ps.log_dirty         = true;
        ps.pair_rx_id        = -1;
        ps.multiframe_number = 0;
        ps.mfn_synced        = false;
        ps.cipher_active     = false;
        ps.cipher_algo       = 0;
        ps.dsc_supported     = false;
        ps.dsaa2_supported   = false;
        ps.dsc2_supported    = false;
        ps.c_len = 0;
        memset(ps.c_buf, 0, sizeof(ps.c_buf));
        if (has_default_ck_) {
            memcpy(ps.ck, default_ck_, sizeof(ps.ck));
            ps.ck_len        = default_ck_len_;
            ps.cipher_algo   = default_algo_;
            ps.has_ck        = true;
            ps.cipher_active = default_enable_decrypt_;
        } else {
            ps.ck_len        = 0;
            ps.has_ck        = false;
            memset(ps.ck, 0, sizeof(ps.ck));
        }
        memset(ps.part_id, 0, 5);
        g72x_init_state(&ps.g721_state);
        if (ps.g722_state) {
            g722_decoder_destroy(ps.g722_state);
            ps.g722_state = nullptr;
        }
    }

    uint16_t bit_len = pkt.bit_len ? pkt.bit_len : static_cast<uint16_t>(P32_D_FIELD_BITS);

    // Decode A-field
    bool a_ok = decode_afield(pkt.bits, bit_len, rx_id);

    // Decode B-field voice / D80 if A-field was valid
    if (a_ok)
        decode_bfield(pkt.bits, bit_len, rx_id);

    // Try to pair PP with its RFP
    try_pair(rx_id);

    // Propagate qt and multiframe sync to paired PP and reset its G.721 state
    if (pkt.type == PartType::RFP && ps.qt_rcvd && ps.pair_rx_id >= 0) {
        PartState& pp = parts_[ps.pair_rx_id];
        if (!pp.qt_rcvd) {
            pp.qt_rcvd = true;
            pp.log_dirty = true;
            g72x_init_state(&pp.g721_state);
        }
        if (ps.mfn_synced) {
            pp.multiframe_number = ps.multiframe_number;
            pp.mfn_synced        = true;
        }
    }

    // Publish on: new part registered, part_id newly received, voice change,
    // or periodic stats update every 100 packets so caller sees CRC diagnostics
    bool periodic = (ps.packet_cnt % 100 == 0) && ps.packet_cnt > 0;
    if (ps.log_dirty || periodic) {
        publish_update();
        ps.log_dirty = false;
    }
}

void PacketDecoder::notify_lost(int rx_id) noexcept {
    if (rx_id < 0 || rx_id >= MAX_PARTS) return;
    PartState& ps = parts_[rx_id];
    bool had_id   = ps.part_id_rcvd;

    if (ps.pair_rx_id >= 0) {
        PartState& pair = parts_[ps.pair_rx_id];
        if (ps.type == PartType::RFP) pair.voice_present = false;
        pair.pair_rx_id = -1;
    }

    if (ps.g722_state) {
        g722_decoder_destroy(ps.g722_state);
    }
    ps = PartState{};
    ps.pair_rx_id = -1;
    ps.g722_state = nullptr;
    g72x_init_state(&ps.g721_state);

    if (had_id) publish_update();
}

int PacketDecoder::active_count() const noexcept {
    int n = 0;
    for (auto& p : parts_) if (p.active) ++n;
    return n;
}

bool PacketDecoder::get_part(int rx_id, PartInfo& out) const noexcept {
    if (rx_id < 0 || rx_id >= MAX_PARTS) return false;
    const PartState& ps = parts_[rx_id];
    if (!ps.active) return false;
    out.rx_id            = rx_id;
    out.type             = ps.type;
    out.voice_present    = ps.voice_present;
    out.part_id_valid    = ps.part_id_rcvd;
    out.qt_synced        = ps.qt_rcvd;
    out.slot             = ps.slot;
    out.cipher_active    = ps.cipher_active;
    out.cipher_algo      = ps.cipher_algo;
    out.dsc_supported    = ps.dsc_supported;
    out.dsaa2_supported  = ps.dsaa2_supported;
    out.dsc2_supported   = ps.dsc2_supported;
    out.multiframe_num   = ps.multiframe_number;
    out.mfn_synced       = ps.mfn_synced;
    out.packets_ok       = ps.packet_cnt;
    out.packets_bad_crc  = ps.bad_crc_cnt;
    out.voice_frames_ok  = ps.voice_frames_ok;
    out.voice_xcrc_fail  = ps.voice_xcrc_fail;
    out.voice_skipped    = ps.voice_skipped;
    out.security_level   = dect_audit_security_level(&ps.audit);
    out.iv_reuse_count   = ps.audit.iv_reuse_count;
    out.late_encryption  = ps.audit.late_encryption_warned;
    memcpy(out.part_id, ps.part_id, 5);
    return true;
}

} // namespace dedective
