/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef PEACH_RX_H
#define PEACH_RX_H
#include "PeachSrng.h"
#include "PeachEapolDiag.h"
#include "PeachRxWbmDiag.h"

#define PEACH_RX_BUFFERS 256u
#define PEACH_RX_BUFFER_BYTES 4096u
#define PEACH_RX_LINKS 1023u
#define PEACH_RX_QUEUE_BYTES (16u * 512u + 128u)
#define PEACH_RX_DMA_BYTES (PEACH_RX_LINKS * 128u + PEACH_RX_QUEUE_BYTES + \
                            PEACH_RX_BUFFERS * PEACH_RX_BUFFER_BYTES)

typedef struct {
    unsigned peer, tid, encrypted, cipher, key_index, multicast, decrypted;
    uint64_t pn;
    unsigned char transmitter[6];
    /* (HakiOS 2026-12-08) A-MSDU member: 0 a whole MPDU, 1 the first MSDU of several, 2 a middle one, 3 the last */
    unsigned amsdu;
} PeachRxInfo;
typedef int (*PeachReceive)(void *, const void *, size_t, const PeachRxInfo *);

typedef struct {
    PeachSrng *rings;
    PeachMhiDma memory, links, queues, buffers;
    unsigned prepared, started, repost, in_flight, peer_metadata_version;
    unsigned char owned[PEACH_RX_BUFFERS];
    uint32_t cookies[PEACH_RX_BUFFERS];
    uint64_t received, discarded, released;
    /* RXDMA/REO WBM returns indexed by source, push reason and raw code. */
    uint64_t wbm_returns[2][4][32];
    PeachEapolRxDiag eapol;
    uint32_t last_register, last_value, last_descriptor[8];
    int error;
    /* (HakiOS 2026-12-06) why packets are dropped: per rule (see reap_reo), by REO error code (REO destination
     * DWORD7 bits 3..7) for error-pushed entries, links reaped per ring, the last dropped descriptor and flags */
    unsigned drop_why[12], drop_reo_error[32], drop_links[4];
    uint32_t drop_last[8], drop_last_flags, drop_last_end;
    /* (HakiOS 2026-12-06) MPDUs with the aggregation bits (index: 1 = word 0x30 bit 28, 2 = word 0x34 bit 30, 3 both) */
    uint64_t aggregated[4];
    uint32_t aggregated_w30, aggregated_w34;
    /* (HakiOS 2026-12-06 pk22) the source line of the check that stopped RX; strays = completions naming one of OUR
     * buffer slots at the right address but not owned / an old cookie (a duplicate): skipped, up to 64 per boot */
    unsigned invalid_line, stray, stray_line;
    uint32_t stray_last[8];
    /* (pk23) packets dropped for an unexpected TLV layout: count, by reason bits (1 done, 2 msdu_end tag, 4 mpdu_start
     * tag), by REO first/last bits (d[4] & 3), the last descriptor and its three TLV words */
    unsigned format_drops, format_why[8], format_first_last[4];
    uint32_t format_last[8], format_tlv[3];
    /* (HakiOS 2026-12-08) the mpdu_start TLV (header + 120 bytes) of the A-MSDU being received, kept from its first
     * MSDU (Peach writes none for the later ones); later = later MSDUs taken with it */
    uint32_t amsdu_mpdu[31];
    unsigned amsdu_open, amsdu_later;
} PeachRx;
extern unsigned peach_rx_accept_aggregated;

/* One worker; no transient allocation. Queue descriptors are unbound until
 * peer setup. Initial non-BA queues have PN disabled: protected peers need
 * explicit PN/BA configuration before they can be connected. */
int peach_rx_prepare(PeachRx *, PeachSrng rings[PeachSrngKinds], PeachMhiDma);
/* Host rings and the idle link pool are started/seeded before WMI INIT.
 * After HTT setup, this final step publishes packet buffers and filters. */
int peach_rx_start(PeachRx *, PeachHtt *, unsigned pdev, unsigned peer_metadata_version);
PeachMhiDma peach_rx_queue(const PeachRx *, unsigned tid);
/* (HakiOS 2026-12-06) one REO queue descriptor (512 B, 128-aligned; 128 B for TID 16) written at BYTES. window 0: the
 * non-BA default (QoS 2, non-QoS 1); else the block-ack window agreed with the AP (2..256). SSN 0..4095: the
 * starting sequence (SVLD set), -1: none. Fresh storage only. */
void peach_rx_queue_descriptor(void *bytes, unsigned tid, unsigned window, int ssn);
/* After peer retirement only: use fresh retained storage. Old descriptors
 * may still be cached by REO and must never be cleared or reassigned. */
int peach_rx_new_queues(PeachRx *, PeachMhiDma);
/* Callback borrows a complete Ethernet MSDU only until it returns. No data
 * callback means discard; configuring RX does not publish a NIC. Linked
 * exceptions are dropped/reclaimed through SW2WBM. Unknown ownership stops
 * the DP with all DMA retained. */
int peach_rx_poll(PeachRx *, PeachReceive, void *);
#endif
