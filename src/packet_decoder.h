#pragma once
#include "packet_receiver.h"
#include "g72x.h"
#include "g722_decoder.h"
#include "dect_audit.h"
#include "dect_pcap.h"
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#ifdef DEDECTIVE_WITH_DSC
#include "dsc_collector.h"
#endif

namespace dedective {

// Part information reported to the application layer
struct PartInfo {
    int      rx_id;
    PartType type;
    uint8_t  part_id[5];      // DECT RFPI / IPUI (5 bytes)
    bool     voice_present;
    bool     part_id_valid;
    bool     qt_synced;
    uint8_t  slot;            // DECT timeslot (0–23)

    // Cipher / capability / multiframe status (passive detection)
    bool     cipher_active;
    uint8_t  cipher_algo;     // 0 = unknown, 0x01 = DSC, 0x02 = DSC2, 0x7F = proprietary
    bool     dsc_supported;   // Qt Qh=3, bit a37
    bool     dsaa2_supported; // Qt Qh=11, bit a43
    bool     dsc2_supported;  // Qt Qh=11, bit a44
    uint32_t multiframe_num;  // 24-bit multiframe number from Qt Qh=6 (a24..a47)
    bool     mfn_synced;

    uint64_t packets_ok;      // A-field CRC passes
    uint64_t packets_bad_crc; // A-field CRC failures
    uint64_t voice_frames_ok; // B-field voice decode successes
    uint64_t voice_xcrc_fail; // B-field X-CRC failures
    uint64_t voice_skipped;   // skipped (qt not ready)

    // Passive Security Audit & IV-Reuse diagnostics
    int      security_level;  // 0..3 (0=open, 1=PT-auth, 2=voice-enc, 3=voice+sig-enc)
    uint32_t iv_reuse_count;
    bool     late_encryption;

    std::string part_id_hex() const;
    std::string type_str()    const { return (type == PartType::RFP) ? "RFP" : "PP"; }
};

// Callback invoked whenever the parts list changes (new part / voice change)
using PartCallback = std::function<void(const PartInfo parts[], int count)>;

// Callback invoked with decoded PCM audio (80 samples, 8 kHz, 16-bit mono)
using VoiceCallback = std::function<void(int rx_id, const int16_t* pcm, size_t count)>;

// Optional callback invoked with decrypted & descrambled 100-byte D80 B-field
using D80BfieldCallback = std::function<void(int rx_id, const uint8_t* bfield_100, size_t len)>;


// PacketDecoder
// =============
// Original DECT packet decoder implementation; public protocol behavior only.
//
// Validates A-field CRC (RCRC-16), extracts Part ID, voice presence,
// Qt capabilities (DSC/DSAA2/DSC2) and 24-bit multiframe number,
// tracks pairing of RFP/PP, and decodes the B-field voice data through
// G.721 ADPCM to produce 16-bit PCM audio output.

class PacketDecoder {
public:
    explicit PacketDecoder(PartCallback on_update = nullptr,
                           VoiceCallback on_voice = nullptr);
    ~PacketDecoder();

    // Feed a received packet from PacketReceiver
    void process_packet(const ReceivedPacket& pkt) noexcept;

    // Mark a part as lost (call when PacketReceiver fires on_lost)
    void notify_lost(int rx_id) noexcept;

    // Current snapshot of detected parts (for polling)
    int  active_count() const noexcept;
    bool get_part(int rx_id, PartInfo& out) const noexcept;

    // Configure 64-bit (DSC) or 128-bit (DSC2) Cipher Key (CK) and encryption state
    void set_cipher_key(int rx_id, const uint8_t ck[8], bool enable_decrypt = true) noexcept;
    void set_cipher_key_128(int rx_id, const uint8_t ck[16], uint8_t algo = 0x02, bool enable_decrypt = true) noexcept;
    void clear_cipher_key(int rx_id) noexcept;
    void set_cipher_active(int rx_id, bool active) noexcept;
    void set_default_cipher_key(const uint8_t ck[8], bool enable_decrypt = true) noexcept;
    void set_default_cipher_key_128(const uint8_t ck[16], uint8_t algo = 0x02, bool enable_decrypt = true) noexcept;
    void clear_default_cipher_key() noexcept;
    void set_bfield_format(uint8_t fmt) noexcept; // 0=unprotected, 1=singlesubfield, 2=multisubfield
    void set_d80_callback(D80BfieldCallback cb) noexcept { on_d80_ = std::move(cb); }
    bool start_ks_capture(const std::string& prefix, bool append = false) noexcept;
    void stop_ks_capture() noexcept;
    bool start_pcap_capture(const std::string& path, uint8_t channel = 0, bool append = false) noexcept;
    void stop_pcap_capture() noexcept;
    void set_pcap_channel(uint8_t channel) noexcept;
    void set_shared_pcap(dect_pcap_t* pcap, std::mutex* mtx, uint8_t channel) noexcept;
    bool start_audit_log(const std::string& path, bool append = false) noexcept;
    void stop_audit_log() noexcept;
    void set_shared_audit_log(FILE* fp, std::mutex* mtx) noexcept;

    // Helper for ETSI EN 300 175-5 Clause 7.7.10 <<CIPHER-INFO>> octet 3
    static void parse_cipher_info_octet3(uint8_t octet3,
                                         bool& enable,
                                         uint8_t& algo_id) noexcept;

private:
    // ── A-field CRC (RCRC-16, CCITT variant) ──────────────────────────────
    static uint16_t calc_rcrc(const uint8_t* data, unsigned len) noexcept;

    // ── B-field X-CRC (5-bit: 84 test bits for P32, 164 test bits for D80) ─
    static uint8_t  calc_xcrc(const uint8_t* b_field) noexcept;
    static uint8_t  calc_xcrc_d80(const uint8_t* b_field) noexcept;

    // ── descramble B-field ────────────────────────────────────────────────
    static void descramble(const uint8_t* b_field_in,
                           uint8_t*       nibbles_out, // 80 nibbles (4-bit values)
                           uint8_t        frame_number) noexcept;
    static void descramble_d80(const uint8_t* b_field_in,
                               uint8_t*       b_field_out, // 100 bytes
                               uint8_t        frame_number) noexcept;

    // ── B-field voice / D80 decode ────────────────────────────────────────
    void decode_bfield(const uint8_t* bits, uint16_t bit_len, int rx_id) noexcept;

    // ── A-field decode ────────────────────────────────────────────────────
    // Returns true if CRC passes.
    bool decode_afield(const uint8_t* bits, uint16_t bit_len, int rx_id) noexcept;

    // ── part bookkeeping ──────────────────────────────────────────────────
    struct PartState {
        bool     active            = false;
        bool     voice_present     = false;
        bool     part_id_rcvd      = false;
        bool     qt_rcvd           = false;
        bool     log_dirty         = false;
        uint8_t  frame_number      = 0;
        uint8_t  slot              = 0;
        uint64_t rx_seq            = 0;
        uint8_t  part_id[5]        = {};
        PartType type              = PartType::RFP;
        uint64_t packet_cnt        = 0;
        uint64_t bad_crc_cnt       = 0;
        int      pair_rx_id        = -1; // -1 = no pair
        g72x_state g721_state      = {}; // per-part G.721 ADPCM decoder state
        G722_DEC_CTX* g722_state   = nullptr; // per-part G.722 wideband decoder state
        uint64_t voice_frames_ok   = 0;  // B-field voice decode successes
        uint64_t voice_xcrc_fail   = 0;  // B-field X-CRC failures
        uint64_t voice_skipped     = 0;  // skipped (qt not ready, etc.)

        uint32_t multiframe_number = 0;
        bool     mfn_synced        = false;
        bool     cipher_active     = false;
        uint8_t  cipher_algo       = 0;
        bool     dsc_supported     = false;
        bool     dsaa2_supported   = false;
        bool     dsc2_supported    = false;
        bool     has_ck            = false;
        uint8_t  ck[16]            = {};
        uint8_t  ck_len            = 0;
        uint8_t  c_buf[64]         = {};
        uint8_t  c_len             = 0;
        bool     has_rs_pairing    = false;
        uint8_t  rs_pairing[8]     = {};
        bool     has_auth_req      = false;
        uint8_t  last_rs_auth[8]   = {};
        uint8_t  last_rand_f[8]    = {};
        bool     has_auth_res      = false;
        uint8_t  last_res1[4]      = {};
        uint8_t  last_af[8]        = {};
        bool     has_last_af       = false;
        dect_audit_part_t audit    = {};
    };

    PartState parts_[MAX_PARTS];

    static bool ids_equal(const uint8_t* a, const uint8_t* b) noexcept;
    void try_pair(int rx_id) noexcept;
    void publish_update() noexcept;
    void feed_cchannel_segment(int rx_id, const uint8_t seg[5]) noexcept;

    bool          has_default_ck_         = false;
    uint8_t       default_ck_[16]         = {};
    uint8_t       default_ck_len_         = 0;
    uint8_t       default_algo_           = 0;
    bool          default_enable_decrypt_ = false;
    uint8_t       bfield_format_          = 0;
#ifdef DEDECTIVE_WITH_DSC
    bool            ks_capture_active_    = false;
    dsc_collector_t ks_collector_         = {};
    FILE*           auth_log_fp_          = nullptr;
#endif
    bool            pcap_active_          = false;
    dect_pcap_t     pcap_                 = {};
    dect_pcap_t*    shared_pcap_          = nullptr;
    std::mutex*     shared_pcap_mutex_    = nullptr;
    uint8_t         pcap_channel_         = 0;
    FILE*           audit_log_fp_         = nullptr;
    FILE*           shared_audit_fp_      = nullptr;
    std::mutex*     shared_audit_mutex_   = nullptr;

    bool has_pcap_output() const noexcept { return pcap_active_ || shared_pcap_ != nullptr; }
    void write_pcap_packet(bool is_pp, uint8_t slot, uint8_t fn,
                           const uint8_t af[8], const uint8_t* bf,
                           size_t blen, uint8_t xcrc) noexcept;
    FILE* active_audit_fp() const noexcept { return shared_audit_fp_ ? shared_audit_fp_ : audit_log_fp_; }

    PartCallback  on_update_;
    VoiceCallback     on_voice_;
    D80BfieldCallback on_d80_;
};

} // namespace dedective
