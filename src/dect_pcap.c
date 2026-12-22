#include "dect_pcap.h"
#include <string.h>
#include <time.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <sys/time.h>
#endif

typedef struct {
    uint32_t magic_number;
    uint16_t version_major;
    uint16_t version_minor;
    int32_t  thiszone;
    uint32_t sigfigs;
    uint32_t snaplen;
    uint32_t network;
} pcap_hdr_t;

typedef struct {
    uint32_t ts_sec;
    uint32_t ts_usec;
    uint32_t incl_len;
    uint32_t orig_len;
} pcaprec_hdr_t;

static void get_timestamp(uint32_t *sec, uint32_t *usec) {
#ifdef _WIN32
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    uint64_t t = (((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime) - 116444736000000000ULL;
    *sec  = (uint32_t)(t / 10000000ULL);
    *usec = (uint32_t)((t % 10000000ULL) / 10ULL);
#else
    struct timeval tv;
    gettimeofday(&tv, NULL);
    *sec  = (uint32_t)tv.tv_sec;
    *usec = (uint32_t)tv.tv_usec;
#endif
}

bool dect_pcap_open(dect_pcap_t *pcap, const char *path) {
    if (!pcap || !path || !path[0]) return false;
    memset(pcap, 0, sizeof(*pcap));
    pcap->fp = fopen(path, "wb");
    if (!pcap->fp) return false;

    pcap_hdr_t hdr;
    hdr.magic_number  = 0xa1b2c3d4u;
    hdr.version_major = 2u;
    hdr.version_minor = 4u;
    hdr.thiszone      = 0;
    hdr.sigfigs       = 0u;
    hdr.snaplen       = 65535u;
    hdr.network       = 1u; /* DLT_EN10MB (Ethernet-encapsulated DECT, Wireshark packet-dect) */

    if (fwrite(&hdr, sizeof(hdr), 1, pcap->fp) != 1) {
        fclose(pcap->fp);
        pcap->fp = NULL;
        return false;
    }
    fflush(pcap->fp);
    return true;
}

bool dect_pcap_open_append(dect_pcap_t *pcap, const char *path) {
    if (!pcap || !path || !path[0]) return false;
    FILE *check = fopen(path, "rb");
    bool has_header = false;
    if (check) {
        fseek(check, 0, SEEK_END);
        long sz = ftell(check);
        has_header = (sz >= (long)sizeof(pcap_hdr_t));
        fclose(check);
    }
    if (!has_header) {
        return dect_pcap_open(pcap, path);
    }
    memset(pcap, 0, sizeof(*pcap));
    pcap->fp = fopen(path, "ab");
    return pcap->fp != NULL;
}

void dect_pcap_close(dect_pcap_t *pcap) {
    if (!pcap) return;
    if (pcap->fp) {
        fclose(pcap->fp);
        pcap->fp = NULL;
    }
}

bool dect_pcap_write_packet(dect_pcap_t *pcap,
                            bool is_pp,
                            uint8_t channel,
                            uint8_t slot,
                            uint8_t frame_num,
                            const uint8_t afield[8],
                            const uint8_t *bfield,
                            size_t bfield_len,
                            uint8_t xcrc) {
    if (!pcap || !pcap->fp || !afield || !bfield) return false;
    if (bfield_len > 100u) return false;

    /* 14B Ethernet II (EtherType 0x2323) + 5B DECT meta + 5B preamble/sync + 8B A + B + 1B XCRC */
    uint8_t buf[14 + 5 + 5 + 8 + 100 + 1];
    memset(buf, 0, sizeof(buf));

    /* Ethernet II header: Dst=00.., Src=00.., EtherType=0x2323 */
    buf[12] = 0x23u;
    buf[13] = 0x23u;

    /* deDECTed / Wireshark DECT pseudo-header */
    buf[14] = 0x00u;                 /* Transceiver mode: Receive */
    buf[15] = channel;               /* DECT channel */
    buf[16] = slot;                  /* Timeslot (0..23) */
    buf[17] = (uint8_t)(frame_num & 0x0Fu);
    buf[18] = 0x1Fu;                 /* Placeholder RSSI */

    /* Preamble (3B) + Sync word (2B): AAAAAA E98A (RFP) or 555555 1675 (PP) */
    if (!is_pp) {
        buf[19] = 0xAAu; buf[20] = 0xAAu; buf[21] = 0xAAu;
        buf[22] = 0xE9u; buf[23] = 0x8Au;
    } else {
        buf[19] = 0x55u; buf[20] = 0x55u; buf[21] = 0x55u;
        buf[22] = 0x16u; buf[23] = 0x75u;
    }

    memcpy(&buf[24], afield, 8);
    memcpy(&buf[32], bfield, bfield_len);
    buf[32 + bfield_len] = xcrc;

    uint32_t pkt_len = (uint32_t)(32u + bfield_len + 1u);
    pcaprec_hdr_t rec;
    get_timestamp(&rec.ts_sec, &rec.ts_usec);
    rec.incl_len = pkt_len;
    rec.orig_len = pkt_len;

    if (fwrite(&rec, sizeof(rec), 1, pcap->fp) != 1) return false;
    if (fwrite(buf, pkt_len, 1, pcap->fp) != 1) return false;

    pcap->packet_count++;
    return true;
}
