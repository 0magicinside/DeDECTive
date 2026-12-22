#ifndef DECT_PCAP_H
#define DECT_PCAP_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    FILE *fp;
    uint64_t packet_count;
} dect_pcap_t;

/* Open a libpcap file (DLT_EN10MB = 1, Ethernet-encapsulated DECT 0x2323) */
bool dect_pcap_open(dect_pcap_t *pcap, const char *path);

/* Open a libpcap file in append mode (writes global header only if file is new/empty) */
bool dect_pcap_open_append(dect_pcap_t *pcap, const char *path);

/* Close the libpcap file */
void dect_pcap_close(dect_pcap_t *pcap);

/* Write one DECT packet (A-field 8 bytes + B-field 40 or 100 bytes + X-CRC 1 byte) */
bool dect_pcap_write_packet(dect_pcap_t *pcap,
                            bool is_pp,
                            uint8_t channel,
                            uint8_t slot,
                            uint8_t frame_num,
                            const uint8_t afield[8],
                            const uint8_t *bfield,
                            size_t bfield_len,
                            uint8_t xcrc);

#ifdef __cplusplus
}
#endif

#endif /* DECT_PCAP_H */
